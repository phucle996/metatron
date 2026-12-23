use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use metatron_backup::{BackupChunkConfig, read_local_backup, write_local_backup};
use metatron_core::{IoPath, JobId, JobPriority, MetatronError, NamespaceMode, NsId};
use metatron_engine::{QAckReq, QEnqueueReq, WriteOpts};
use metatron_mem::{HierarchicalTimingWheel, TimerEntry, TimerKind};
use metatron_observability::{ActiveOpProbe, NoopProbe};
use metatron_sim::{SimHarness, SimRng};
use metatron_wal::{WAL_HEADER_LEN, WalOp, WalWriter, replay_dir};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("metatron_sim_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pressure_hysteresis_and_queue_survival() {
    let mut rng = SimRng::new(0x11A0_5501);
    let total_ram = 2 * 1024 * 1024;
    let mut shard = SimHarness::new_shard(total_ram, 1_000, None);
    let ns = NsId(1);
    shard
        .register_namespace(SimHarness::make_ns(
            1,
            NamespaceMode::Ephemeral,
            total_ram,
            500,
        ))
        .unwrap();

    let mut p = NoopProbe;
    let mut inserted = 0usize;
    let mut max_ttl = 0u64;
    let mut arena_full_hit = false;

    for i in 0..600usize {
        let key = format!("cache:{i:04}");
        let val = rng.next_bytes(4000);
        let ttl = rng.range_u64(150, 900);
        match shard.set(ns, key.as_bytes(), &val, ttl, false, &mut p) {
            Ok(()) => {
                inserted += 1;
                max_ttl = max_ttl.max(ttl);
            }
            Err(MetatronError::MemoryPressure(_)) => {
                arena_full_hit = true;
                break;
            }
            Err(e) => panic!("unexpected cache fill error: {e}"),
        }
    }
    assert!(arena_full_hit);
    assert!(inserted >= 400);
    assert_eq!(shard.queue_used_bytes(), 0);

    let admitted = shard.pressure().apply_sample(900, 1_000);
    assert!(!admitted);
    assert!(!shard.pressure().cache_admit());
    assert_eq!(shard.pressure().used_pct(), 90);

    let mut probe = ActiveOpProbe::shallow(0);
    assert!(matches!(
        shard.set(ns, b"blocked_key", b"blocked_val", 500, false, &mut probe),
        Err(MetatronError::MemoryPressure(_))
    ));
    assert!(!probe.finish_report().cache_admit);

    let mut enqueued_jobs = Vec::new();
    for i in 0..24usize {
        let dk = format!("ai:pressure:{i}");
        let payload = rng.next_bytes(512);
        let out = shard
            .q_enqueue(
                QEnqueueReq {
                    ns_id: ns,
                    queue: "critical",
                    dedup_key: Some(dk.as_bytes()),
                    priority: JobPriority::High,
                    delay_ms: 0,
                    max_retries: 2,
                    payload: &payload,
                },
                &mut p,
            )
            .unwrap();
        assert!(!out.dedup_cache_hit);
        enqueued_jobs.push((out.job_id, payload));
    }
    assert!(shard.queue_used_bytes() > 0);

    for (expected_id, expected_payload) in enqueued_jobs {
        let leased = shard
            .q_lease_job(ns, "critical", 1_000, &mut p)
            .unwrap()
            .unwrap();
        assert_eq!(leased.job_id, expected_id);
        assert_eq!(leased.payload, expected_payload);
        let ack = shard
            .q_ack(
                QAckReq {
                    ns_id: ns,
                    queue: "critical",
                    job_id: leased.job_id,
                    fencing_token: leased.fencing_token,
                    result: Some(b"computed_under_pressure"),
                    result_ttl_ms: 5_000,
                },
                &mut p,
            )
            .unwrap();
        assert!(ack.acked);
        assert!(!ack.cached_result);
        assert!(ack.cache_skipped_pressure);
    }
    assert_eq!(shard.queue_used_bytes(), 0);

    let mut total_expired = 0usize;
    let mut total_reclaimed = 0usize;
    let mut elapsed = 0u64;
    while elapsed <= max_ttl + 50 {
        let step = rng.range_u64(15, 75);
        shard.advance_manual_clock(step);
        elapsed += step;
        let tick = shard.tick();
        total_expired += tick.kv_expired;
        total_reclaimed += tick.reclaimed_pages;
    }

    assert_eq!(total_expired, inserted);
    assert_eq!(shard.cache_used_bytes(), 0);
    assert!(total_reclaimed >= 20);
    assert!(
        shard
            .metrics()
            .madvise_reclaimed_pages
            .load(Ordering::Relaxed)
            >= total_reclaimed as u64
    );

    assert!(!shard.pressure().apply_sample(870, 1_000));
    assert!(!shard.pressure().cache_admit());
    assert!(matches!(
        shard.set(ns, b"hysteresis_hold", b"v", 500, false, &mut p),
        Err(MetatronError::MemoryPressure(_))
    ));

    assert!(shard.pressure().apply_sample(850, 1_000));
    assert!(shard.pressure().cache_admit());

    shard
        .set(ns, b"resumed_key", b"resumed_val", 5_000, false, &mut p)
        .unwrap();
    assert_eq!(
        shard.get(ns, b"resumed_key", &mut p).unwrap(),
        Some(b"resumed_val".to_vec())
    );

    let post_enq = shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "critical",
                dedup_key: Some(b"ai:resumed"),
                priority: JobPriority::Normal,
                delay_ms: 0,
                max_retries: 1,
                payload: b"work",
            },
            &mut p,
        )
        .unwrap();
    let post_lease = shard
        .q_lease_job(ns, "critical", 1_000, &mut p)
        .unwrap()
        .unwrap();
    assert_eq!(post_lease.job_id, post_enq.job_id);
    let post_ack = shard
        .q_ack(
            QAckReq {
                ns_id: ns,
                queue: "critical",
                job_id: post_lease.job_id,
                fencing_token: post_lease.fencing_token,
                result: Some(b"cached_after_recovery"),
                result_ttl_ms: 5_000,
            },
            &mut p,
        )
        .unwrap();
    assert!(post_ack.acked && post_ack.cached_result && !post_ack.cache_skipped_pressure);

    let dedup = shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "critical",
                dedup_key: Some(b"ai:resumed"),
                priority: JobPriority::Normal,
                delay_ms: 0,
                max_retries: 1,
                payload: b"work-dup",
            },
            &mut p,
        )
        .unwrap();
    assert!(dedup.dedup_cache_hit);
    assert_eq!(dedup.cached_result, Some(b"cached_after_recovery".to_vec()));
}

#[test]
fn namespace_quota_isolation() {
    let mut rng = SimRng::new(0x22B0_7702);
    let mut shard = SimHarness::new_shard(16 * 1024 * 1024, 5_000, None);
    let ns_a = NsId(1);
    let ns_b = NsId(2);
    let limit_a = 64 * 1024;
    let limit_b = 2 * 1024 * 1024;

    shard
        .register_namespace(SimHarness::make_ns(
            1,
            NamespaceMode::Ephemeral,
            limit_a,
            60_000,
        ))
        .unwrap();
    shard
        .register_namespace(SimHarness::make_ns(
            2,
            NamespaceMode::Ephemeral,
            limit_b,
            60_000,
        ))
        .unwrap();

    let mut p = NoopProbe;
    let mut oracle_a: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    let mut oracle_b: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    let mut quota_hits_a_cache = 0usize;
    let mut quota_hits_a_queue = 0usize;
    let mut jobs_acked_b = 0usize;

    for step in 0..240usize {
        let key_a = format!("a:{step:04}").into_bytes();
        let val_a = rng.next_bytes(2000);
        match shard.set(ns_a, &key_a, &val_a, 30_000, false, &mut p) {
            Ok(()) => {
                oracle_a.insert(key_a, val_a);
            }
            Err(MetatronError::QuotaExceeded(_)) => {
                quota_hits_a_cache += 1;
            }
            Err(e) => panic!("unexpected ns_a cache error: {e}"),
        }

        if step % 3 == 0 {
            let payload_a = rng.next_bytes(4000);
            match shard.q_enqueue(
                QEnqueueReq {
                    ns_id: ns_a,
                    queue: "qa",
                    dedup_key: None,
                    priority: JobPriority::Normal,
                    delay_ms: 0,
                    max_retries: 1,
                    payload: &payload_a,
                },
                &mut p,
            ) {
                Ok(_) => {}
                Err(MetatronError::QuotaExceeded(_)) => {
                    quota_hits_a_queue += 1;
                }
                Err(e) => panic!("unexpected ns_a queue error: {e}"),
            }
        }

        let key_b = format!("b:{:02}", rng.next_usize(48)).into_bytes();
        let val_b_len = rng.range_u64(64, 1500) as usize;
        let val_b = rng.next_bytes(val_b_len);
        shard
            .set(ns_b, &key_b, &val_b, 30_000, false, &mut p)
            .unwrap();
        oracle_b.insert(key_b.clone(), val_b.clone());
        assert_eq!(shard.get(ns_b, &key_b, &mut p).unwrap(), Some(val_b));

        if step % 2 == 0 {
            let payload_b = rng.next_bytes(512);
            let enq = shard
                .q_enqueue(
                    QEnqueueReq {
                        ns_id: ns_b,
                        queue: "qb",
                        dedup_key: None,
                        priority: JobPriority::High,
                        delay_ms: 0,
                        max_retries: 1,
                        payload: &payload_b,
                    },
                    &mut p,
                )
                .unwrap();
            let leased = shard.q_lease_job(ns_b, "qb", 500, &mut p).unwrap().unwrap();
            assert_eq!(leased.job_id, enq.job_id);
            assert_eq!(leased.payload, payload_b);
            let ack = shard
                .q_ack(
                    QAckReq {
                        ns_id: ns_b,
                        queue: "qb",
                        job_id: leased.job_id,
                        fencing_token: leased.fencing_token,
                        result: None,
                        result_ttl_ms: 0,
                    },
                    &mut p,
                )
                .unwrap();
            assert!(ack.acked);
            jobs_acked_b += 1;
        }
    }

    assert!(quota_hits_a_cache > 150);
    assert!(quota_hits_a_queue > 50);
    assert_eq!(jobs_acked_b, 120);
    assert_eq!(
        shard.metrics().quota_exceeded_total.load(Ordering::Relaxed),
        (quota_hits_a_cache + quota_hits_a_queue) as u64
    );

    let stats_a = shard.namespace_stats(ns_a).unwrap();
    let stats_b = shard.namespace_stats(ns_b).unwrap();
    assert!(stats_a.cache_used_bytes <= limit_a);
    assert!(stats_a.queue_used_bytes <= limit_a);
    assert_eq!(stats_a.key_count, oracle_a.len());
    assert_eq!(stats_b.key_count, oracle_b.len());
    assert_eq!(stats_b.queue_used_bytes, 0);

    for (k, v) in &oracle_a {
        assert_eq!(shard.get(ns_a, k, &mut p).unwrap().as_ref(), Some(v));
    }
    for (k, v) in &oracle_b {
        assert_eq!(shard.get(ns_b, k, &mut p).unwrap().as_ref(), Some(v));
    }
}

#[test]
fn wheel_1ms_oracle() {
    let mut rng = SimRng::new(0x33C0_9903);
    let start_ms = 1_337u64;
    let mut wheel = HierarchicalTimingWheel::new(start_ms);
    let mut oracle: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut next_id = 1u64;

    let mut schedule_one = |w: &mut HierarchicalTimingWheel,
                            ora: &mut BTreeMap<u64, Vec<u64>>,
                            expire_ms: u64,
                            kind: TimerKind| {
        let id = next_id;
        next_id += 1;
        w.schedule(TimerEntry {
            expire_ms,
            ns_id: NsId(1),
            kind,
            target_id: id,
            aux: expire_ms,
        });
        ora.entry(expire_ms).or_default().push(id);
    };

    let day_ms = 86_400_000u64;
    let boundary_deltas = [
        0u64,
        1,
        2,
        254,
        255,
        256,
        257,
        16_383,
        16_384,
        16_385,
        1_048_575,
        1_048_576,
        1_048_577,
        67_108_863,
        67_108_864,
        67_108_865,
        (1u64 << 32) - 1,
        1u64 << 32,
        (1u64 << 32) + 1,
        50 * day_ms,
        52 * day_ms + 12_345,
        60 * day_ms,
    ];
    for &delta in &boundary_deltas {
        schedule_one(
            &mut wheel,
            &mut oracle,
            start_ms + delta,
            TimerKind::KvExpire,
        );
    }

    let kinds = [
        TimerKind::KvExpire,
        TimerKind::QueueDelay,
        TimerKind::QueueLease,
    ];
    for _ in 0..2_400usize {
        let delta = match rng.next_usize(6) {
            0 => rng.range_u64(1, 255),
            1 => rng.range_u64(256, 16_383),
            2 => rng.range_u64(16_384, 1_048_575),
            3 => rng.range_u64(1_048_576, 67_108_863),
            4 => rng.range_u64(67_108_864, (1u64 << 32) - 1),
            _ => rng.range_u64(50 * day_ms, 65 * day_ms),
        };
        let kind = kinds[rng.next_usize(kinds.len())];
        schedule_one(&mut wheel, &mut oracle, start_ms + delta, kind);
    }

    let mut fired_seen: HashSet<u64> = HashSet::new();
    let mut now_ms = start_ms;
    let mut dynamic_added = 0usize;

    let advance_and_check = |w: &mut HierarchicalTimingWheel,
                             ora: &mut BTreeMap<u64, Vec<u64>>,
                             seen: &mut HashSet<u64>,
                             target_ms: u64| {
        let mut actual_ids = Vec::new();
        let count = w.advance(target_ms, &mut |entry| {
            assert!(entry.expire_ms <= target_ms);
            assert_eq!(entry.aux, entry.expire_ms);
            assert!(
                seen.insert(entry.target_id),
                "double fire for timer {}",
                entry.target_id
            );
            actual_ids.push(entry.target_id);
        });
        assert_eq!(count, actual_ids.len());

        let mut expected_ids = Vec::new();
        while let Some((&exp, _)) = ora.first_key_value() {
            if exp > target_ms {
                break;
            }
            if let Some(ids) = ora.remove(&exp) {
                expected_ids.extend(ids);
            }
        }
        actual_ids.sort_unstable();
        expected_ids.sort_unstable();
        assert_eq!(actual_ids, expected_ids);
        assert_eq!(w.current_ms(), target_ms);
    };

    advance_and_check(&mut wheel, &mut oracle, &mut fired_seen, start_ms);

    let exact_probes = [
        start_ms + 1,
        start_ms + 255,
        start_ms + 256,
        start_ms + 16_384,
        start_ms + 1_048_576,
        start_ms + 67_108_864,
        start_ms + (1u64 << 32),
        start_ms + 50 * day_ms,
    ];
    let mut probe_idx = 0usize;

    while let Some((&next_due, _)) = oracle.first_key_value() {
        let gap = next_due.saturating_sub(now_ms);
        let step = if gap <= 32 {
            rng.range_u64(1, gap.max(1))
        } else if gap <= 1_024 {
            rng.range_u64(1, 97)
        } else if gap <= 1_048_576 {
            rng.range_u64(17, (gap / 2).max(17))
        } else {
            rng.range_u64(1_021, (gap / 2).max(1_021))
        };
        let mut target_ms = now_ms.saturating_add(step);

        if probe_idx < exact_probes.len() {
            let probe_tick = exact_probes[probe_idx];
            if now_ms < probe_tick - 1 && target_ms >= probe_tick {
                target_ms = probe_tick - 1;
            } else if now_ms == probe_tick - 1 {
                target_ms = probe_tick;
                probe_idx += 1;
            } else if target_ms >= probe_tick {
                probe_idx += 1;
            }
        }

        advance_and_check(&mut wheel, &mut oracle, &mut fired_seen, target_ms);
        now_ms = target_ms;

        if dynamic_added < 150 && rng.gen_bool(20) {
            let extra_delta = match rng.next_usize(3) {
                0 => rng.range_u64(1, 300),
                1 => rng.range_u64(16_000, 40_000),
                _ => rng.range_u64(50 * day_ms, 52 * day_ms),
            };
            let kind = kinds[rng.next_usize(kinds.len())];
            schedule_one(&mut wheel, &mut oracle, now_ms + extra_delta, kind);
            dynamic_added += 1;
        }
    }

    let total_scheduled = (next_id - 1) as usize;
    assert!(total_scheduled >= 2_500);
    assert!(oracle.is_empty());
    assert!(wheel.is_empty());
    assert_eq!(fired_seen.len(), total_scheduled);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OracleJobState {
    Ready,
    Delayed(u64),
    InFlight { token: u64, expire_ms: u64 },
    Dlq,
    Acked,
}

#[derive(Debug, Clone)]
struct OracleJob {
    priority: JobPriority,
    attempts: u32,
    max_retries: u32,
    dedup_key: Option<Vec<u8>>,
    payload: Vec<u8>,
    state: OracleJobState,
}

#[test]
fn queue_fencing_dlq_dedup_oracle() {
    let mut rng = SimRng::new(0x44D0_BB04);
    let mut shard = SimHarness::new_shard(16 * 1024 * 1024, 10_000, None);
    let ns = NsId(1);
    shard
        .register_namespace(SimHarness::make_ns(
            1,
            NamespaceMode::Ephemeral,
            8 * 1024 * 1024,
            60_000,
        ))
        .unwrap();

    let mut p = NoopProbe;
    let queue_name = "agent_jobs";
    let mut jobs: HashMap<JobId, OracleJob> = HashMap::new();
    let mut dlq_order: VecDeque<JobId> = VecDeque::new();
    let mut zombies: Vec<(JobId, u64)> = Vec::new();
    let mut dedup_cache: HashMap<Vec<u8>, (Vec<u8>, u64)> = HashMap::new();

    let mut max_token = 0u64;
    let mut dedup_hits = 0usize;
    let mut zombie_fencing_rejects = 0usize;
    let mut dlq_transitions = 0usize;
    let mut dlq_requeued = 0usize;
    let mut delayed_promotions = 0usize;
    let mut prio_leased = [0usize; 3];
    let priorities = [JobPriority::High, JobPriority::Normal, JobPriority::Low];

    for step in 0..480usize {
        let now_ms = shard.now_ms();
        let action = rng.next_usize(100);
        let allow_enqueue = step < 360;

        if allow_enqueue && (action < 38 || step < 24) {
            let priority = priorities[rng.next_usize(3)];
            let delay_ms = if rng.gen_bool(35) {
                rng.range_u64(10, 180)
            } else {
                0
            };
            let max_retries = rng.range_u64(0, 2) as u32;
            let dedup_key = if rng.gen_bool(45) {
                Some(format!("agent:dk:{:02}", rng.next_usize(18)).into_bytes())
            } else {
                None
            };
            let payload = format!("job_payload_{step}").into_bytes();

            let expected_hit = dedup_key.as_ref().and_then(|dk| {
                dedup_cache
                    .get(dk)
                    .filter(|(_, exp)| now_ms < *exp)
                    .map(|(res, _)| res.clone())
            });

            let out = shard
                .q_enqueue(
                    QEnqueueReq {
                        ns_id: ns,
                        queue: queue_name,
                        dedup_key: dedup_key.as_deref(),
                        priority,
                        delay_ms,
                        max_retries,
                        payload: &payload,
                    },
                    &mut p,
                )
                .unwrap();

            if let Some(cached) = expected_hit {
                assert!(out.dedup_cache_hit);
                assert_eq!(out.job_id, JobId(0));
                assert_eq!(out.cached_result, Some(cached));
                dedup_hits += 1;
            } else {
                assert!(!out.dedup_cache_hit);
                assert_ne!(out.job_id, JobId(0));
                let state = if delay_ms > 0 {
                    OracleJobState::Delayed(now_ms + delay_ms)
                } else {
                    OracleJobState::Ready
                };
                jobs.insert(
                    out.job_id,
                    OracleJob {
                        priority,
                        attempts: 0,
                        max_retries,
                        dedup_key,
                        payload,
                        state,
                    },
                );
            }
        } else if action < 78 {
            let expected_prio = jobs
                .values()
                .filter(|j| j.state == OracleJobState::Ready)
                .map(|j| j.priority.as_index())
                .min();

            let vis_ms = rng.range_u64(20, 100);
            let leased = shard.q_lease_job(ns, queue_name, vis_ms, &mut p).unwrap();
            match (expected_prio, leased) {
                (None, None) => {}
                (Some(exp_p), Some(job)) => {
                    assert_eq!(job.priority.as_index(), exp_p);
                    assert!(job.fencing_token > max_token);
                    max_token = job.fencing_token;
                    prio_leased[exp_p] += 1;

                    let entry = jobs.get_mut(&job.job_id).unwrap();
                    assert_eq!(entry.state, OracleJobState::Ready);
                    assert_eq!(entry.attempts, job.attempts);
                    assert_eq!(entry.max_retries, job.max_retries);
                    assert_eq!(entry.payload, job.payload);
                    assert_eq!(entry.dedup_key, job.dedup_key);
                    entry.state = OracleJobState::InFlight {
                        token: job.fencing_token,
                        expire_ms: now_ms + vis_ms,
                    };

                    let worker_roll = rng.next_usize(100);
                    if worker_roll < 40 {
                        let result = entry.dedup_key.as_ref().map(|_| {
                            format!("res:{}:{}", job.job_id.0, job.fencing_token).into_bytes()
                        });
                        let result_ttl = if result.is_some() { 1_500 } else { 0 };
                        let ack = shard
                            .q_ack(
                                QAckReq {
                                    ns_id: ns,
                                    queue: queue_name,
                                    job_id: job.job_id,
                                    fencing_token: job.fencing_token,
                                    result: result.as_deref(),
                                    result_ttl_ms: result_ttl,
                                },
                                &mut p,
                            )
                            .unwrap();
                        assert!(ack.acked && !ack.cache_skipped_pressure);
                        if let (Some(dk), Some(res)) = (&entry.dedup_key, result) {
                            assert!(ack.cached_result);
                            dedup_cache.insert(dk.clone(), (res, now_ms + result_ttl));
                        }
                        entry.state = OracleJobState::Acked;
                    } else if worker_roll < 68 {
                        let nack_delay = if rng.gen_bool(40) {
                            rng.range_u64(15, 80)
                        } else {
                            0
                        };
                        let will_retry = entry.attempts < entry.max_retries;
                        let retried = shard
                            .q_nack(
                                ns,
                                queue_name,
                                job.job_id,
                                job.fencing_token,
                                nack_delay,
                                &mut p,
                            )
                            .unwrap();
                        assert_eq!(retried, will_retry);
                        entry.attempts += 1;
                        if will_retry {
                            entry.state = if nack_delay > 0 {
                                OracleJobState::Delayed(now_ms + nack_delay)
                            } else {
                                OracleJobState::Ready
                            };
                        } else {
                            entry.state = OracleJobState::Dlq;
                            dlq_order.push_back(job.job_id);
                            dlq_transitions += 1;
                        }
                    } else {
                        zombies.push((job.job_id, job.fencing_token));
                    }
                }
                (exp, got) => panic!("lease mismatch: expected_prio={exp:?}, got={got:?}"),
            }
        } else if action < 90 {
            let delta = rng.range_u64(15, 110);
            shard.advance_manual_clock(delta);
            let tick = shard.tick();
            let t = shard.now_ms();

            let mut exp_promoted = 0usize;
            let mut exp_retried = 0usize;
            let mut exp_dlq = 0usize;
            let mut newly_dlq = Vec::new();

            for (&job_id, job) in &mut jobs {
                match job.state {
                    OracleJobState::Delayed(ready_at) if ready_at <= t => {
                        job.state = OracleJobState::Ready;
                        exp_promoted += 1;
                    }
                    OracleJobState::InFlight { expire_ms, .. } if expire_ms <= t => {
                        let will_retry = job.attempts < job.max_retries;
                        job.attempts += 1;
                        if will_retry {
                            job.state = OracleJobState::Ready;
                            exp_retried += 1;
                        } else {
                            job.state = OracleJobState::Dlq;
                            newly_dlq.push(job_id);
                            exp_dlq += 1;
                        }
                    }
                    _ => {}
                }
            }
            assert_eq!(tick.queue_delayed_ready, exp_promoted);
            assert_eq!(tick.queue_leases_retried, exp_retried);
            assert_eq!(tick.queue_leases_dlq, exp_dlq);
            delayed_promotions += exp_promoted;
            dlq_transitions += exp_dlq;
            if !newly_dlq.is_empty() {
                let actual_dlq = shard.q_dlq_peek(ns, queue_name, 1_000, &mut p).unwrap();
                dlq_order = actual_dlq.into_iter().map(|d| d.job_id).collect();
            }

            let mut remaining_zombies = Vec::new();
            for (z_job_id, stale_tok) in zombies.drain(..) {
                let st = jobs[&z_job_id].state;
                let still_same_lease = matches!(
                    st,
                    OracleJobState::InFlight { token, .. } if token == stale_tok
                );
                if still_same_lease {
                    remaining_zombies.push((z_job_id, stale_tok));
                    continue;
                }
                let use_ack = rng.gen_bool(50);
                let res = if use_ack {
                    shard
                        .q_ack(
                            QAckReq {
                                ns_id: ns,
                                queue: queue_name,
                                job_id: z_job_id,
                                fencing_token: stale_tok,
                                result: Some(b"zombie_poison"),
                                result_ttl_ms: 5_000,
                            },
                            &mut p,
                        )
                        .map(|_| ())
                } else {
                    shard
                        .q_nack(ns, queue_name, z_job_id, stale_tok, 0, &mut p)
                        .map(|_| ())
                };

                match st {
                    OracleJobState::InFlight { token, .. } => {
                        assert!(matches!(
                            res,
                            Err(MetatronError::FencingMismatch { expected, actual })
                                if expected == token && actual == stale_tok
                        ));
                        zombie_fencing_rejects += 1;
                    }
                    OracleJobState::Ready | OracleJobState::Delayed(_) | OracleJobState::Dlq => {
                        assert!(matches!(
                            res,
                            Err(MetatronError::FencingMismatch { expected: 0, actual })
                                if actual == stale_tok
                        ));
                        zombie_fencing_rejects += 1;
                    }
                    OracleJobState::Acked => {
                        assert!(matches!(res, Err(MetatronError::NotFound(_))));
                    }
                }
            }
            zombies = remaining_zombies;
        } else if !dlq_order.is_empty() {
            let peeked = shard.q_dlq_peek(ns, queue_name, 100, &mut p).unwrap();
            assert_eq!(peeked.len(), dlq_order.len());
            for (entry, &exp_id) in peeked.iter().zip(dlq_order.iter()) {
                assert_eq!(entry.job_id, exp_id);
                let oj = &jobs[&exp_id];
                assert_eq!(entry.attempts, oj.max_retries + 1);
            }
            let take = rng.range_u64(1, 2) as usize;
            let got = shard.q_dlq_requeue(ns, queue_name, take, &mut p).unwrap();
            let expected_take = take.min(dlq_order.len());
            assert_eq!(got, expected_take);
            for _ in 0..got {
                let id = dlq_order.pop_front().unwrap();
                let oj = jobs.get_mut(&id).unwrap();
                oj.attempts = 0;
                oj.state = OracleJobState::Ready;
            }
            dlq_requeued += got;
        }

        let stats = shard.q_stats(ns, queue_name, &mut p).unwrap();
        let mut rh = 0usize;
        let mut rn = 0usize;
        let mut rl = 0usize;
        let mut inf = 0usize;
        let mut del = 0usize;
        let mut dlq = 0usize;
        for j in jobs.values() {
            match j.state {
                OracleJobState::Ready => match j.priority {
                    JobPriority::High => rh += 1,
                    JobPriority::Normal => rn += 1,
                    JobPriority::Low => rl += 1,
                },
                OracleJobState::InFlight { .. } => inf += 1,
                OracleJobState::Delayed(_) => del += 1,
                OracleJobState::Dlq => dlq += 1,
                OracleJobState::Acked => {}
            }
        }
        assert_eq!(stats.ready_high, rh);
        assert_eq!(stats.ready_normal, rn);
        assert_eq!(stats.ready_low, rl);
        assert_eq!(stats.inflight, inf);
        assert_eq!(stats.delayed, del);
        assert_eq!(stats.dlq, dlq);
    }

    assert!(dedup_hits >= 10);
    assert!(zombie_fencing_rejects >= 10);
    assert!(dlq_transitions >= 5);
    assert!(dlq_requeued >= 2);
    assert!(delayed_promotions >= 10);
    assert!(prio_leased[0] > 0 && prio_leased[1] > 0 && prio_leased[2] > 0);
    assert_eq!(
        shard.metrics().dedup_cache_hits.load(Ordering::Relaxed),
        dedup_hits as u64
    );
}

#[test]
fn durable_wal_crash_and_backup_parity() {
    let mut rng = SimRng::new(0x55E0_DD05);
    let tmp = TempDirGuard::new("wal_backup_parity");
    let wal_dir = tmp.0.join("wal");
    let backup_path = tmp.0.join("snapshot.mtrb");

    let start_ms = 50_000u64;
    let total_ram = 16 * 1024 * 1024;
    let ns = NsId(7);

    let writer = WalWriter::open(&wal_dir, 0, IoPath::Posix, 64 * 1024, 16 * 1024).unwrap();
    let mut live = SimHarness::new_shard(total_ram, start_ms, Some(writer));
    live.register_namespace(SimHarness::make_ns(
        7,
        NamespaceMode::Durable,
        8 * 1024 * 1024,
        120_000,
    ))
    .unwrap();

    let mut p = NoopProbe;
    let mut active_leases: Vec<(Vec<u8>, Vec<u8>, u64)> = Vec::new();
    let mut inflight_jobs: Vec<(String, JobId, u64)> = Vec::new();
    let queues = ["durable_q0", "durable_q1"];
    let priorities = [JobPriority::High, JobPriority::Normal, JobPriority::Low];
    let mut ops_executed = 0usize;

    for step in 0..500usize {
        if step % 25 == 0 {
            live.advance_manual_clock(rng.range_u64(5, 25));
            live.tick();
        }

        match rng.next_usize(12) {
            0 | 1 => {
                let key = format!("kv:{:02}", rng.next_usize(40)).into_bytes();
                let val_len = rng.range_u64(16, 256) as usize;
                let val = rng.next_bytes(val_len);
                let pinned = rng.gen_bool(30);
                let ttl = if pinned {
                    0
                } else {
                    rng.range_u64(60_000, 180_000)
                };
                live.set(ns, &key, &val, ttl, pinned, &mut p).unwrap();
            }
            2 => {
                let key = format!("kv:{:02}", rng.next_usize(40)).into_bytes();
                let _ = live.del(ns, &key, &mut p).unwrap();
            }
            3 => {
                let key = format!("cnt:{:02}", rng.next_usize(12)).into_bytes();
                let delta = rng.range_u64(1, 20) as i64 - 5;
                let _ = live.incr(ns, &key, delta, 120_000, false, &mut p).unwrap();
            }
            4 => {
                let key = format!("cas:{:02}", rng.next_usize(12)).into_bytes();
                let cur = live.get(ns, &key, &mut p).unwrap();
                let next_val = format!("cas_v_{step}").into_bytes();
                let ok = live
                    .cas(
                        ns,
                        &key,
                        cur.as_deref(),
                        &next_val,
                        WriteOpts {
                            ttl_ms: 120_000,
                            pinned: false,
                        },
                        &mut p,
                    )
                    .unwrap();
                assert!(ok);
            }
            5 => {
                let key = format!("hash:{:02}", rng.next_usize(10)).into_bytes();
                let field = format!("f{:02}", rng.next_usize(8)).into_bytes();
                if rng.gen_bool(75) {
                    let val_len = rng.range_u64(8, 96) as usize;
                    let val = rng.next_bytes(val_len);
                    let _ = live
                        .hset(
                            ns,
                            &key,
                            &field,
                            &val,
                            WriteOpts {
                                ttl_ms: 120_000,
                                pinned: false,
                            },
                            &mut p,
                        )
                        .unwrap();
                } else {
                    let _ = live.hdel(ns, &key, &field, &mut p).unwrap();
                }
            }
            6 => {
                let key = format!("zset:{:02}", rng.next_usize(8)).into_bytes();
                let member = format!("m{:02}", rng.next_usize(12)).into_bytes();
                if rng.gen_bool(75) {
                    let score = (rng.range_u64(0, 10_000) as f64) / 10.0;
                    let _ = live
                        .zadd(
                            ns,
                            &key,
                            score,
                            &member,
                            WriteOpts {
                                ttl_ms: 120_000,
                                pinned: false,
                            },
                            &mut p,
                        )
                        .unwrap();
                } else {
                    let _ = live.zrem(ns, &key, &member, &mut p).unwrap();
                }
            }
            7 => {
                let key = format!("rl:{:02}", rng.next_usize(8)).into_bytes();
                let _ = live.rate_limit(ns, &key, 100, 60_000, 1, &mut p).unwrap();
            }
            8 => {
                if !active_leases.is_empty() && rng.gen_bool(55) {
                    let idx = rng.next_usize(active_leases.len());
                    let (lk, owner, tok) = active_leases[idx].clone();
                    if rng.gen_bool(50) {
                        let _ = live
                            .lease_renew(ns, &lk, &owner, tok, 120_000, &mut p)
                            .unwrap();
                    } else {
                        let _ = live.lease_release(ns, &lk, &owner, tok, &mut p).unwrap();
                        active_leases.swap_remove(idx);
                    }
                } else {
                    let lk = format!("lease:{:02}", rng.next_usize(10)).into_bytes();
                    let owner = format!("owner_{step}").into_bytes();
                    let out = live
                        .lease_acquire(ns, &lk, &owner, 120_000, &mut p)
                        .unwrap();
                    if out.acquired {
                        active_leases.push((lk, owner, out.fencing_token));
                    }
                }
            }
            9 => {
                let q = queues[rng.next_usize(queues.len())];
                let prio = priorities[rng.next_usize(3)];
                let delay_ms = if rng.gen_bool(30) {
                    rng.range_u64(50, 5_000)
                } else {
                    0
                };
                let dk = if rng.gen_bool(40) {
                    Some(format!("qdk:{:02}", rng.next_usize(20)).into_bytes())
                } else {
                    None
                };
                let payload_len = rng.range_u64(32, 192) as usize;
                let payload = rng.next_bytes(payload_len);
                let _ = live
                    .q_enqueue(
                        QEnqueueReq {
                            ns_id: ns,
                            queue: q,
                            dedup_key: dk.as_deref(),
                            priority: prio,
                            delay_ms,
                            max_retries: 1,
                            payload: &payload,
                        },
                        &mut p,
                    )
                    .unwrap();
            }
            10 => {
                let q = queues[rng.next_usize(queues.len())];
                if let Some(job) = live.q_lease_job(ns, q, 60_000, &mut p).unwrap() {
                    inflight_jobs.push((q.to_string(), job.job_id, job.fencing_token));
                }
            }
            _ => {
                if !inflight_jobs.is_empty() {
                    let idx = rng.next_usize(inflight_jobs.len());
                    let (q, jid, tok) = inflight_jobs.swap_remove(idx);
                    if rng.gen_bool(65) {
                        let res = format!("qres_{step}").into_bytes();
                        let _ = live
                            .q_ack(
                                QAckReq {
                                    ns_id: ns,
                                    queue: &q,
                                    job_id: jid,
                                    fencing_token: tok,
                                    result: Some(&res),
                                    result_ttl_ms: 120_000,
                                },
                                &mut p,
                            )
                            .unwrap();
                    } else {
                        let delay = if rng.gen_bool(30) { 2_000 } else { 0 };
                        let _ = live.q_nack(ns, &q, jid, tok, delay, &mut p).unwrap();
                    }
                } else {
                    let q = queues[rng.next_usize(queues.len())];
                    let _ = live.q_dlq_requeue(ns, q, 1, &mut p).unwrap();
                }
            }
        }
        ops_executed += 1;
    }

    assert_eq!(ops_executed, 500);
    live.tick();
    live.wal_flush().unwrap();

    let end_ms = live.now_ms();
    let expected_lsn = live.wal_last_lsn();
    assert!(expected_lsn >= 400);

    let live_canonical = SimHarness::canonical_snapshot(&live, None);
    let live_stats = live.namespace_stats(ns).unwrap();
    let raw_export = live.export_snapshot(None);
    assert!(live_canonical.len() >= 40);

    let backup_cfg = BackupChunkConfig {
        chunk_size_bytes: 2048,
        chunk_timeout_ms: 10_000,
        zstd_level: 3,
    };
    let summary = write_local_backup(&backup_path, &[(0u16, raw_export)], &backup_cfg).unwrap();
    assert!(summary.chunks >= 2);
    assert!(summary.raw_bytes > 0);
    assert!(summary.archive_bytes > 0);

    drop(live);

    let core_wal_dir = wal_dir.join("core_0");
    let mut seg_paths: Vec<PathBuf> = fs::read_dir(&core_wal_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|path| path.is_file())
        .collect();
    seg_paths.sort();
    assert!(!seg_paths.is_empty());
    let last_seg = seg_paths.last().unwrap();

    let mut torn_tail = vec![0u8; WAL_HEADER_LEN + 19];
    torn_tail[0..4].copy_from_slice(&200u32.to_le_bytes());
    torn_tail[4..12].copy_from_slice(&(expected_lsn + 1).to_le_bytes());
    torn_tail[12..16].copy_from_slice(&ns.0.to_le_bytes());
    torn_tail[16] = WalOp::KvSet as u8;
    torn_tail[20..24].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    rng.fill_bytes(&mut torn_tail[WAL_HEADER_LEN..]);

    let mut seg_file = OpenOptions::new().append(true).open(last_seg).unwrap();
    seg_file.write_all(&torn_tail).unwrap();
    seg_file.sync_data().unwrap();
    drop(seg_file);

    let (recovered_lsn, records) = replay_dir(&wal_dir).unwrap();
    assert_eq!(recovered_lsn, expected_lsn);
    assert_eq!(records.len() as u64, expected_lsn);

    let mut wal_shard = SimHarness::new_shard(total_ram, end_ms, None);
    let applied = wal_shard.replay_wal(&records).unwrap();
    assert_eq!(applied, records.len());
    assert_eq!(
        SimHarness::canonical_snapshot(&wal_shard, None),
        live_canonical
    );
    assert_eq!(wal_shard.namespace_stats(ns).unwrap(), live_stats);

    let restored_items = read_local_backup(&backup_path, None).unwrap();
    let mut backup_shard = SimHarness::new_shard(total_ram, end_ms, None);
    let imported = backup_shard.import_snapshot(&restored_items).unwrap();
    assert_eq!(imported, live_canonical.len());
    assert_eq!(
        SimHarness::canonical_snapshot(&backup_shard, None),
        live_canonical
    );
    assert_eq!(backup_shard.namespace_stats(ns).unwrap(), live_stats);

    let post_lease_wal = wal_shard
        .lease_acquire(ns, b"post_crash_lock", b"recovery_worker", 5_000, &mut p)
        .unwrap();
    assert!(post_lease_wal.acquired && post_lease_wal.fencing_token > 0);
    let post_lease_bak = backup_shard
        .lease_acquire(ns, b"post_restore_lock", b"recovery_worker", 5_000, &mut p)
        .unwrap();
    assert!(post_lease_bak.acquired && post_lease_bak.fencing_token > 0);
}

#[test]
fn bitmask_oracle_ttl_wal_and_backup_parity() {
    use metatron_core::BitOpKind;
    use metatron_engine::{BitMaskParams, eval_bitop};

    let mut rng = SimRng::new(0xB17A_A506);
    let tmp = TempDirGuard::new("bitmask_dst");
    let wal_dir = tmp.0.join("wal");
    let backup_path = tmp.0.join("bitmask.mtrb");

    let start_ms = 20_000u64;
    let total_ram = 16 * 1024 * 1024;
    let ns = NsId(9);

    let writer = WalWriter::open(&wal_dir, 0, IoPath::Posix, 64 * 1024, 32 * 1024).unwrap();
    let mut shard = SimHarness::new_shard(total_ram, start_ms, Some(writer));
    shard
        .register_namespace(SimHarness::make_ns(
            9,
            NamespaceMode::Durable,
            8 * 1024 * 1024,
            120_000,
        ))
        .unwrap();

    let mut p = NoopProbe;
    let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let keys: Vec<Vec<u8>> = (0..12).map(|i| format!("bm:{i:02}").into_bytes()).collect();

    for step in 0..400usize {
        if step % 40 == 0 {
            shard.advance_manual_clock(rng.range_u64(1, 10));
            shard.tick();
        }
        let roll = rng.next_usize(100);
        if roll < 45 {
            let k = &keys[rng.next_usize(keys.len())];
            let bit = rng.range_u64(0, 2047);
            let val = rng.gen_bool(55);
            let old = shard
                .bit_set(
                    ns,
                    k,
                    bit,
                    val,
                    WriteOpts {
                        ttl_ms: 120_000,
                        pinned: false,
                    },
                    &mut p,
                )
                .unwrap();

            let entry = oracle.entry(k.clone()).or_default();
            let byte_idx = (bit / 8) as usize;
            let mask = 1u8 << (bit & 7);
            let exp_old = entry.get(byte_idx).is_some_and(|b| (b & mask) != 0);
            assert_eq!(old, exp_old);
            if entry.len() <= byte_idx {
                entry.resize(byte_idx + 1, 0);
            }
            if val {
                entry[byte_idx] |= mask;
            } else {
                entry[byte_idx] &= !mask;
            }
        } else if roll < 80 {
            let k = &keys[rng.next_usize(keys.len())];
            let byte_off = rng.range_u64(0, 128) as u32;
            let mask_len = rng.range_u64(1, 24) as usize;
            let mask_bytes = rng.next_bytes(mask_len);
            let ops = [
                BitOpKind::And,
                BitOpKind::Or,
                BitOpKind::Xor,
                BitOpKind::Not,
                BitOpKind::AndNot,
            ];
            let op = ops[rng.next_usize(ops.len())];
            let out = shard
                .bit_mask(
                    ns,
                    k,
                    BitMaskParams {
                        byte_offset: byte_off,
                        op,
                        mask: &mask_bytes,
                        opts: WriteOpts {
                            ttl_ms: 120_000,
                            pinned: false,
                        },
                    },
                    &mut p,
                )
                .unwrap();

            let entry = oracle.entry(k.clone()).or_default();
            let start = byte_off as usize;
            let end = start + mask_len;
            if entry.len() < end {
                entry.resize(end, 0);
            }
            let exp_prev = entry[start..end].to_vec();
            for (dst, &mb) in entry[start..end].iter_mut().zip(mask_bytes.iter()) {
                *dst = match op {
                    BitOpKind::And => *dst & mb,
                    BitOpKind::Or => *dst | mb,
                    BitOpKind::Xor => *dst ^ mb,
                    BitOpKind::Not => !*dst,
                    BitOpKind::AndNot => *dst & !mb,
                };
            }
            let exp_cur = entry[start..end].to_vec();
            let exp_pop: u64 = entry.iter().map(|b| u64::from(b.count_ones())).sum();
            assert_eq!(out.previous, exp_prev);
            assert_eq!(out.current, exp_cur);
            assert_eq!(out.popcount, exp_pop);
        } else {
            let dst = &keys[rng.next_usize(keys.len())];
            let k1 = &keys[rng.next_usize(keys.len())];
            let k2 = &keys[rng.next_usize(keys.len())];
            let ops = [
                BitOpKind::And,
                BitOpKind::Or,
                BitOpKind::Xor,
                BitOpKind::AndNot,
            ];
            let op = ops[rng.next_usize(ops.len())];

            let s1 = shard.bit_raw_get(ns, k1, &mut p).unwrap();
            let s2 = shard.bit_raw_get(ns, k2, &mut p).unwrap();
            let res = eval_bitop(op, &[&s1, &s2]).unwrap();
            let (byte_len, pop) = shard
                .bit_store_raw(
                    ns,
                    dst,
                    &res,
                    WriteOpts {
                        ttl_ms: 120_000,
                        pinned: false,
                    },
                    &mut p,
                )
                .unwrap();

            let o1 = oracle.get(k1).cloned().unwrap_or_default();
            let o2 = oracle.get(k2).cloned().unwrap_or_default();
            let max_len = o1.len().max(o2.len());
            let mut exp = vec![0u8; max_len];
            for (i, dst_byte) in exp.iter_mut().enumerate().take(max_len) {
                let b1 = o1.get(i).copied().unwrap_or(0);
                let b2 = o2.get(i).copied().unwrap_or(0);
                *dst_byte = match op {
                    BitOpKind::And => b1 & b2,
                    BitOpKind::Or => b1 | b2,
                    BitOpKind::Xor => b1 ^ b2,
                    BitOpKind::AndNot => b1 & !b2,
                    BitOpKind::Not => !b1,
                };
            }
            let exp_pop: u64 = exp.iter().map(|b| u64::from(b.count_ones())).sum();
            assert_eq!(byte_len, exp.len() as u64);
            assert_eq!(pop, exp_pop);
            oracle.insert(dst.clone(), exp);
        }
    }

    for (k, exp) in &oracle {
        let exp_pop: u64 = exp.iter().map(|b| u64::from(b.count_ones())).sum();
        assert_eq!(shard.bit_count(ns, k, 0, -1, &mut p).unwrap(), exp_pop);
        let exp_pos1 = exp.iter().enumerate().find_map(|(bi, &byte)| {
            if byte != 0 {
                Some((bi as u64) * 8 + u64::from(byte.trailing_zeros()))
            } else {
                None
            }
        });
        assert_eq!(shard.bit_pos(ns, k, true, 0, -1, &mut p).unwrap(), exp_pos1);
        for probe_bit in [0u64, 7, 8, 63, 64, 129, 1024] {
            let bi = (probe_bit / 8) as usize;
            let exp_bit = exp
                .get(bi)
                .is_some_and(|b| (b & (1u8 << (probe_bit & 7))) != 0);
            assert_eq!(shard.bit_get(ns, k, probe_bit, &mut p).unwrap(), exp_bit);
        }
    }

    shard.wal_flush().unwrap();
    let end_ms = shard.now_ms();
    let canonical = SimHarness::canonical_snapshot(&shard, None);
    let backup_cfg = BackupChunkConfig {
        chunk_size_bytes: 2048,
        chunk_timeout_ms: 10_000,
        zstd_level: 3,
    };
    write_local_backup(
        &backup_path,
        &[(0u16, shard.export_snapshot(None))],
        &backup_cfg,
    )
    .unwrap();
    drop(shard);

    let (_, records) = replay_dir(&wal_dir).unwrap();
    let mut wal_shard = SimHarness::new_shard(total_ram, end_ms, None);
    wal_shard.replay_wal(&records).unwrap();
    assert_eq!(SimHarness::canonical_snapshot(&wal_shard, None), canonical);

    let restored = read_local_backup(&backup_path, None).unwrap();
    let mut bak_shard = SimHarness::new_shard(total_ram, end_ms, None);
    bak_shard.import_snapshot(&restored).unwrap();
    assert_eq!(SimHarness::canonical_snapshot(&bak_shard, None), canonical);
}

#[test]
fn cluster_raft_partition_rbac_and_durable_failover() {
    use metatron_core::{
        BitOpKind, CLUSTER_SLOTS, PermMask, ReplicationMode, decode_fencing_epoch,
    };
    use metatron_engine::BitMaskParams;
    use metatron_raft::{
        ClusterMetadataState, MetaCommand, RaftAction, RaftConfig, RaftNode, RaftRole,
    };
    use metatron_repl::{
        PrimaryShardRepl, ReplFenceMsg, ReplPlan, ReplicaShardRepl, build_durable_snapshot,
    };

    let mut rng = SimRng::new(0xC105_7E21);
    let ids = [1u32, 2, 3];
    let mut nodes: BTreeMap<u32, RaftNode> = ids
        .iter()
        .map(|&id| {
            let peers: Vec<u32> = ids.iter().copied().filter(|&p| p != id).collect();
            (
                id,
                RaftNode::new(RaftConfig {
                    node_id: id,
                    peers,
                    election_timeout_min_ms: 150,
                    election_timeout_max_ms: 300,
                    heartbeat_interval_ms: 40,
                }),
            )
        })
        .collect();
    let mut states: BTreeMap<u32, ClusterMetadataState> = ids
        .iter()
        .map(|&id| (id, ClusterMetadataState::new()))
        .collect();

    let mut partitioned_node: Option<u32> = None;
    let mut drop_pct: usize = 10;

    let pump = |nodes: &mut BTreeMap<u32, RaftNode>,
                states: &mut BTreeMap<u32, ClusterMetadataState>,
                rng: &mut SimRng,
                partitioned: Option<u32>,
                drop_pct: usize,
                ticks: usize| {
        let mut queue: VecDeque<(u32, u32, metatron_raft::RaftMsg)> = VecDeque::new();
        for _ in 0..ticks {
            for &id in &ids {
                let acts = nodes.get_mut(&id).unwrap().tick(20);
                for act in acts {
                    match act {
                        RaftAction::Send { to, msg } => queue.push_back((id, to, msg)),
                        RaftAction::Apply { entry } => {
                            let _ = states.get_mut(&id).unwrap().apply(&entry.command);
                        }
                        RaftAction::InstallSnapshot { snapshot } => {
                            if let Ok(st) =
                                serde_json::from_slice::<ClusterMetadataState>(&snapshot.data)
                            {
                                states.insert(id, st);
                            }
                        }
                        RaftAction::BecameLeader { .. } | RaftAction::Persist => {}
                    }
                }
            }
            while let Some((from, to, msg)) = queue.pop_front() {
                if partitioned == Some(from) || partitioned == Some(to) {
                    continue;
                }
                if drop_pct > 0 && rng.gen_bool(drop_pct as u8) {
                    continue;
                }
                let acts = nodes.get_mut(&to).unwrap().step(msg);
                for act in acts {
                    match act {
                        RaftAction::Send { to: next_to, msg } => {
                            queue.push_back((to, next_to, msg));
                        }
                        RaftAction::Apply { entry } => {
                            let _ = states.get_mut(&to).unwrap().apply(&entry.command);
                        }
                        RaftAction::InstallSnapshot { snapshot } => {
                            if let Ok(st) =
                                serde_json::from_slice::<ClusterMetadataState>(&snapshot.data)
                            {
                                states.insert(to, st);
                            }
                        }
                        RaftAction::BecameLeader { .. } | RaftAction::Persist => {}
                    }
                }
            }
        }
    };

    // 1. Elect initial leader under 10% packet drop
    pump(
        &mut nodes,
        &mut states,
        &mut rng,
        partitioned_node,
        drop_pct,
        80,
    );
    let leader_id = ids
        .iter()
        .copied()
        .find(|id| nodes[id].role() == RaftRole::Leader)
        .expect("leader elected");

    // 2. Register 3 nodes, central RBAC user, Ephemeral cache ns (RF=1 enforced), Durable ns (RF=2 SemiSync)
    let cmds = vec![
        MetaCommand::RegisterNode {
            node_id: 1,
            client_addr: "10.0.0.1:7420".into(),
            peer_addr: "10.0.0.1:7520".into(),
            core_count: 4,
            now_ms: 1000,
        },
        MetaCommand::RegisterNode {
            node_id: 2,
            client_addr: "10.0.0.2:7420".into(),
            peer_addr: "10.0.0.2:7520".into(),
            core_count: 4,
            now_ms: 1000,
        },
        MetaCommand::RegisterNode {
            node_id: 3,
            client_addr: "10.0.0.3:7420".into(),
            peer_addr: "10.0.0.3:7520".into(),
            core_count: 4,
            now_ms: 1000,
        },
        MetaCommand::CreateNamespace {
            spec: SimHarness::make_ns(20, NamespaceMode::Ephemeral, 8 * 1024 * 1024, 60_000),
            replication_mode: ReplicationMode::SemiSync,
            replication_factor: 3,
            durable_partitions: 3,
        },
        MetaCommand::CreateNamespace {
            spec: SimHarness::make_ns(21, NamespaceMode::Durable, 8 * 1024 * 1024, 60_000),
            replication_mode: ReplicationMode::SemiSync,
            replication_factor: 2,
            durable_partitions: 3,
        },
        MetaCommand::UpsertUserGrant {
            username: "central_app".into(),
            password_salt: Some(vec![7u8; 16]),
            password_hash: Some(vec![9u8; 32]),
            ns_id: 21,
            perms: PermMask::READ.union(PermMask::WRITE).union(PermMask::QUEUE),
        },
    ];
    for cmd in cmds {
        let (_, acts) = nodes.get_mut(&leader_id).unwrap().propose(cmd).unwrap();
        for act in acts {
            if let RaftAction::Apply { entry } = act {
                let _ = states.get_mut(&leader_id).unwrap().apply(&entry.command);
            }
        }
    }
    drop_pct = 0;
    pump(
        &mut nodes,
        &mut states,
        &mut rng,
        partitioned_node,
        drop_pct,
        40,
    );

    for &id in &ids {
        assert_eq!(states[&id], states[&leader_id]);
        assert!(states[&id].users.contains_key("central_app"));
        assert_eq!(states[&id].namespaces[&20].replication_factor, 1);
        assert_eq!(
            states[&id].namespaces[&20].replication_mode,
            ReplicationMode::None
        );
        assert_eq!(states[&id].namespaces[&21].replication_factor, 2);
        assert_eq!(states[&id].slot_owners.len(), CLUSTER_SLOTS);
    }

    // 3. Partition old leader -> majority elects new leader & reassigns Ephemeral slots + fails over Durable group
    let orig_group = states[&leader_id].durable_group(21, 0).unwrap().clone();
    let old_primary = orig_group.primary_node;
    partitioned_node = Some(old_primary);
    pump(&mut nodes, &mut states, &mut rng, partitioned_node, 0, 80);

    let majority_leader = ids
        .iter()
        .copied()
        .find(|&id| id != old_primary && nodes[&id].role() == RaftRole::Leader)
        .expect("majority elects leader");

    let _ = nodes
        .get_mut(&majority_leader)
        .unwrap()
        .propose(MetaCommand::MarkNodeAlive {
            node_id: old_primary,
            alive: false,
            now_ms: 5000,
        })
        .unwrap();
    pump(&mut nodes, &mut states, &mut rng, partitioned_node, 0, 40);

    let after_failover = &states[&majority_leader];
    assert!(
        after_failover
            .slot_owners
            .iter()
            .all(|&o| o != old_primary && o != 0)
    );
    let new_group = after_failover.durable_group(21, 0).unwrap();
    assert_ne!(new_group.primary_node, old_primary);
    assert!(new_group.term_epoch > orig_group.term_epoch);

    // 4. Verify Durable replication engine: snapshot + delta + SemiSync + ReplFence + monotonic fencing epoch
    let ns_durable = NsId(21);
    let ns_cache = NsId(20);
    let mut prim_shard = SimHarness::new_shard(16 * 1024 * 1024, 10_000, None);
    let mut rep_shard = SimHarness::new_shard(16 * 1024 * 1024, 10_000, None);
    prim_shard.set_fencing_epoch(orig_group.term_epoch);
    prim_shard.set_wal_capture(true);
    prim_shard
        .register_namespace(SimHarness::make_ns(
            20,
            NamespaceMode::Ephemeral,
            4 * 1024 * 1024,
            60_000,
        ))
        .unwrap();
    prim_shard
        .register_namespace(SimHarness::make_ns(
            21,
            NamespaceMode::Durable,
            4 * 1024 * 1024,
            60_000,
        ))
        .unwrap();
    rep_shard
        .register_namespace(SimHarness::make_ns(
            21,
            NamespaceMode::Durable,
            4 * 1024 * 1024,
            60_000,
        ))
        .unwrap();

    let mut p = NoopProbe;
    prim_shard
        .set(
            ns_cache,
            b"ephemeral_only",
            b"must_not_replicate",
            60_000,
            false,
            &mut p,
        )
        .unwrap();
    prim_shard
        .set(ns_durable, b"order:1", b"confirmed", 60_000, false, &mut p)
        .unwrap();
    let lease_before = prim_shard
        .lease_acquire(ns_durable, b"lock:order", b"worker-a", 60_000, &mut p)
        .unwrap();
    assert!(lease_before.acquired);
    assert_eq!(decode_fencing_epoch(lease_before.fencing_token), 1);

    let mut prim_repl = PrimaryShardRepl::new(0, orig_group.term_epoch, 1024 * 1024);
    let mut rep_repl = ReplicaShardRepl::new(new_group.primary_node, 0);
    for rec in prim_shard.drain_captured_wal() {
        prim_repl.record_wal(rec).unwrap();
    }

    let snap_chunks = build_durable_snapshot(
        &prim_shard,
        orig_group.term_epoch,
        prim_repl.latest_lsn(),
        None,
        &BackupChunkConfig::default(),
    )
    .unwrap();
    let mut ack = None;
    for chunk in &snap_chunks {
        if let Some(a) = rep_repl
            .apply_snapshot_chunk(&mut rep_shard, chunk)
            .unwrap()
        {
            ack = Some(a);
        }
    }
    prim_repl.handle_ack(ack.unwrap()).unwrap();

    // Incremental delta: Bitmask + WorkQueue
    prim_shard
        .bit_mask(
            ns_durable,
            b"flags",
            BitMaskParams {
                byte_offset: 0,
                op: BitOpKind::Or,
                mask: &[0xAA, 0x55],
                opts: WriteOpts {
                    ttl_ms: 60_000,
                    pinned: false,
                },
            },
            &mut p,
        )
        .unwrap();
    prim_shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns_durable,
                queue: "jobs",
                dedup_key: Some(b"dk-1"),
                priority: JobPriority::High,
                delay_ms: 0,
                max_retries: 3,
                payload: b"run-task",
            },
            &mut p,
        )
        .unwrap();

    for rec in prim_shard.drain_captured_wal() {
        prim_repl.record_wal(rec).unwrap();
    }
    let ReplPlan::SendDelta(batch) = prim_repl.poll_delta(new_group.primary_node, 64).unwrap()
    else {
        panic!("expected delta batch");
    };
    let delta_ack = rep_repl.apply_append_batch(&mut rep_shard, &batch).unwrap();
    prim_repl.handle_ack(delta_ack).unwrap();
    assert!(prim_repl.is_semisync_satisfied(prim_repl.latest_lsn(), 1));

    // Verify Ephemeral key was NEVER replicated, while Durable state has exact parity
    assert!(rep_shard.get(ns_cache, b"ephemeral_only", &mut p).is_err());
    assert_eq!(
        rep_shard
            .get(ns_durable, b"order:1", &mut p)
            .unwrap()
            .as_deref(),
        Some(b"confirmed".as_slice())
    );
    assert_eq!(
        rep_shard
            .bit_count(ns_durable, b"flags", 0, -1, &mut p)
            .unwrap(),
        8
    );

    // Fence old primary & promote replica with higher term_epoch
    assert!(prim_repl.fence(ReplFenceMsg {
        new_epoch: new_group.term_epoch,
        new_primary_node_id: new_group.primary_node,
    }));
    assert!(matches!(
        prim_repl.ensure_writable(),
        Err(MetatronError::NotLeader { .. })
    ));

    let mut promoted_repl = PrimaryShardRepl::new(0, orig_group.term_epoch, 1024 * 1024);
    promoted_repl
        .promote(new_group.term_epoch, &mut rep_shard)
        .unwrap();
    let job_after = rep_shard
        .q_lease_job(ns_durable, "jobs", 30_000, &mut p)
        .unwrap()
        .expect("replicated job leased");
    assert_eq!(job_after.payload, b"run-task");
    assert!(job_after.fencing_token > lease_before.fencing_token);
    assert_eq!(
        decode_fencing_epoch(job_after.fencing_token),
        new_group.term_epoch
    );
}
