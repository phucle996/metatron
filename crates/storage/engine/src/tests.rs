use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use metatron_core::{
    CoreClock, IoPath, JobId, JobPriority, MetatronError, NamespaceMode, NamespaceSpec, NsId,
};
use metatron_mem::MemoryPressureMonitor;
use metatron_observability::{ActiveOpProbe, CoreMetricsShard, NoopProbe};
use metatron_wal::{WalWriter, replay_dir};

use crate::{CoreShard, QAckReq, QEnqueueReq, SnapshotItem, WriteOpts};

fn test_shard(total_ram: u64, start_ms: u64) -> CoreShard {
    let pressure = Arc::new(MemoryPressureMonitor::default());
    let metrics = Arc::new(CoreMetricsShard::new());
    CoreShard::new_with_clock(
        0,
        total_ram,
        CoreClock::new_manual(start_ms),
        None,
        pressure,
        metrics,
    )
}

fn ns_spec(
    id: u32,
    mode: NamespaceMode,
    ram_limit_bytes: u64,
    default_ttl_ms: u64,
) -> NamespaceSpec {
    NamespaceSpec {
        ns_id: NsId(id),
        name: format!("ns_{id}"),
        mode,
        ram_limit_bytes,
        default_ttl_ms,
    }
}

#[test]
fn namespace_lifecycle() {
    let mut shard = test_shard(10 * 1024 * 1024, 1_000);
    assert_eq!(shard.queue_limit_bytes(), 10 * 1024 * 1024 / 10);
    assert_eq!(
        shard.cache_limit_bytes(),
        10 * 1024 * 1024 - shard.queue_limit_bytes()
    );

    let ns = NsId(1);
    shard
        .register_namespace(ns_spec(1, NamespaceMode::Ephemeral, 2 * 1024 * 1024, 5_000))
        .unwrap();
    assert!(matches!(
        shard.register_namespace(ns_spec(1, NamespaceMode::Ephemeral, 1024, 1000)),
        Err(MetatronError::NamespaceExists(1))
    ));

    let mut p = NoopProbe;
    shard.set(ns, b"k1", b"v1", 0, false, &mut p).unwrap();
    shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "jobs",
                dedup_key: None,
                priority: JobPriority::Normal,
                delay_ms: 0,
                max_retries: 1,
                payload: b"payload",
            },
            &mut p,
        )
        .unwrap();

    let stats = shard.namespace_stats(ns).unwrap();
    assert_eq!(stats.key_count, 1);
    assert_eq!(stats.queue_count, 1);
    assert_eq!(stats.ready_jobs, 1);
    assert!(stats.cache_used_bytes > 0);
    assert!(stats.queue_used_bytes > 0);

    shard.drop_namespace(ns).unwrap();
    assert!(matches!(
        shard.namespace_stats(ns),
        Err(MetatronError::NamespaceNotFound(1))
    ));
    assert_eq!(shard.cache_used_bytes(), 0);
    assert_eq!(shard.queue_used_bytes(), 0);

    let tick = shard.tick();
    assert!(tick.reclaimed_pages >= 2);
    assert!(
        shard
            .metrics()
            .madvise_reclaimed_pages
            .load(Ordering::Relaxed)
            >= 2
    );
}

#[test]
fn kv_ops_ttl_quota_pressure() {
    let mut shard = test_shard(4 * 1024 * 1024, 10_000);
    let ns = NsId(1);
    shard
        .register_namespace(ns_spec(1, NamespaceMode::Ephemeral, 256, 500))
        .unwrap();

    let mut probe = ActiveOpProbe::shallow(0);
    shard.set(ns, b"k1", b"v1", 0, false, &mut probe).unwrap();
    let rep = probe.finish_report();
    assert_eq!(rep.owner_core, 0);
    assert!(rep.cache_admit);
    assert!(rep.slab_alloc_bytes >= 32);

    let mut p = NoopProbe;
    assert_eq!(shard.get(ns, b"k1", &mut p).unwrap(), Some(b"v1".to_vec()));
    assert_eq!(shard.ttl_ms(ns, b"k1", &mut p).unwrap(), Some(500));

    assert!(shard.touch(ns, b"k1", 1_000, &mut p).unwrap());
    assert_eq!(shard.ttl_ms(ns, b"k1", &mut p).unwrap(), Some(1_000));

    shard.advance_manual_clock(600);
    let t1 = shard.tick();
    assert_eq!(t1.kv_expired, 0);
    assert_eq!(shard.get(ns, b"k1", &mut p).unwrap(), Some(b"v1".to_vec()));

    shard.advance_manual_clock(400);
    let t2 = shard.tick();
    assert_eq!(t2.kv_expired, 1);
    assert_eq!(shard.get(ns, b"k1", &mut p).unwrap(), None);

    assert!(
        !shard
            .cas(
                ns,
                b"c1",
                Some(b"wrong"),
                b"new",
                WriteOpts::default(),
                &mut p
            )
            .unwrap()
    );
    assert!(
        shard
            .cas(
                ns,
                b"c1",
                None,
                b"init",
                WriteOpts {
                    ttl_ms: 0,
                    pinned: true
                },
                &mut p
            )
            .unwrap()
    );
    assert_eq!(shard.ttl_ms(ns, b"c1", &mut p).unwrap(), Some(0));
    assert!(
        shard
            .cas(
                ns,
                b"c1",
                Some(b"init"),
                b"next",
                WriteOpts {
                    ttl_ms: 0,
                    pinned: true
                },
                &mut p
            )
            .unwrap()
    );
    assert_eq!(
        shard.get(ns, b"c1", &mut p).unwrap(),
        Some(b"next".to_vec())
    );
    assert!(shard.del(ns, b"c1", &mut p).unwrap());
    assert!(!shard.del(ns, b"c1", &mut p).unwrap());

    assert_eq!(shard.incr(ns, b"cnt", 5, 0, true, &mut p).unwrap(), 5);
    assert_eq!(shard.incr(ns, b"cnt", -2, 0, true, &mut p).unwrap(), 3);
    assert_eq!(shard.get(ns, b"cnt", &mut p).unwrap(), Some(b"3".to_vec()));

    let big = vec![b'x'; 512];
    assert!(matches!(
        shard.set(ns, b"big", &big, 0, false, &mut p),
        Err(MetatronError::QuotaExceeded(_))
    ));
    assert_eq!(
        shard.metrics().quota_exceeded_total.load(Ordering::Relaxed),
        1
    );

    shard.pressure().apply_sample(95, 100);
    assert!(matches!(
        shard.set(ns, b"drop", b"v", 0, false, &mut p),
        Err(MetatronError::MemoryPressure(_))
    ));
    assert_eq!(
        shard.metrics().cache_pressure_skips.load(Ordering::Relaxed),
        1
    );

    shard.set(ns, b"pin", b"v", 0, true, &mut p).unwrap();
    assert_eq!(shard.get(ns, b"pin", &mut p).unwrap(), Some(b"v".to_vec()));
}

#[test]
fn rate_limit_gcra() {
    let mut shard = test_shard(2 * 1024 * 1024, 1_000);
    let ns = NsId(1);
    shard
        .register_namespace(ns_spec(1, NamespaceMode::Ephemeral, 1024 * 1024, 5_000))
        .unwrap();

    let mut p = NoopProbe;
    for expected_rem in [2u64, 1, 0] {
        let out = shard.rate_limit(ns, b"rl:u1", 3, 300, 1, &mut p).unwrap();
        assert!(out.allowed);
        assert_eq!(out.remaining, expected_rem);
        assert_eq!(out.retry_after_ms, 0);
    }

    let denied = shard.rate_limit(ns, b"rl:u1", 3, 300, 1, &mut p).unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.remaining, 0);
    assert_eq!(denied.retry_after_ms, 100);

    shard.advance_manual_clock(100);
    let ok = shard.rate_limit(ns, b"rl:u1", 3, 300, 1, &mut p).unwrap();
    assert!(ok.allowed);
    assert_eq!(ok.remaining, 0);
}

#[test]
fn lease_fencing() {
    let mut shard = test_shard(2 * 1024 * 1024, 5_000);
    let ns = NsId(1);
    shard
        .register_namespace(ns_spec(1, NamespaceMode::Ephemeral, 1024 * 1024, 5_000))
        .unwrap();
    let mut p = NoopProbe;

    let a = shard
        .lease_acquire(ns, b"lock:1", b"owner-a", 100, &mut p)
        .unwrap();
    assert!(a.acquired);
    assert_eq!(a.fencing_token, 1);

    let b = shard
        .lease_acquire(ns, b"lock:1", b"owner-b", 100, &mut p)
        .unwrap();
    assert!(!b.acquired);
    assert_eq!(b.fencing_token, 0);

    assert!(matches!(
        shard.lease_renew(ns, b"lock:1", b"owner-a", 99, 100, &mut p),
        Err(MetatronError::FencingMismatch {
            expected: 1,
            actual: 99
        })
    ));
    assert!(
        shard
            .lease_renew(ns, b"lock:1", b"owner-a", 1, 200, &mut p)
            .unwrap()
    );

    assert!(matches!(
        shard.lease_release(ns, b"lock:1", b"owner-b", 1, &mut p),
        Err(MetatronError::PermissionDenied(_))
    ));
    assert!(
        shard
            .lease_release(ns, b"lock:1", b"owner-a", 1, &mut p)
            .unwrap()
    );

    let c = shard
        .lease_acquire(ns, b"lock:1", b"owner-b", 50, &mut p)
        .unwrap();
    assert!(c.acquired);
    assert_eq!(c.fencing_token, 2);

    shard.advance_manual_clock(60);
    shard.tick();
    let d = shard
        .lease_acquire(ns, b"lock:1", b"owner-c", 50, &mut p)
        .unwrap();
    assert!(d.acquired);
    assert_eq!(d.fencing_token, 3);
}

#[test]
fn hash_and_zset() {
    let mut shard = test_shard(2 * 1024 * 1024, 1_000);
    let ns = NsId(1);
    shard
        .register_namespace(ns_spec(1, NamespaceMode::Ephemeral, 1024 * 1024, 5_000))
        .unwrap();
    let mut p = NoopProbe;
    let opts = WriteOpts {
        ttl_ms: 0,
        pinned: true,
    };

    assert!(shard.hset(ns, b"h1", b"f1", b"v1", opts, &mut p).unwrap());
    assert!(shard.hset(ns, b"h1", b"f2", b"v2", opts, &mut p).unwrap());
    assert!(!shard.hset(ns, b"h1", b"f1", b"v1b", opts, &mut p).unwrap());
    assert_eq!(
        shard.hget(ns, b"h1", b"f1", &mut p).unwrap(),
        Some(b"v1b".to_vec())
    );
    assert_eq!(
        shard.hget(ns, b"h1", b"f2", &mut p).unwrap(),
        Some(b"v2".to_vec())
    );
    assert!(shard.hdel(ns, b"h1", b"f1", &mut p).unwrap());
    assert_eq!(shard.hget(ns, b"h1", b"f1", &mut p).unwrap(), None);
    assert!(shard.hdel(ns, b"h1", b"f2", &mut p).unwrap());
    assert!(!shard.hdel(ns, b"h1", b"f2", &mut p).unwrap());

    assert!(shard.zadd(ns, b"z1", 10.0, b"b", opts, &mut p).unwrap());
    assert!(shard.zadd(ns, b"z1", -5.5, b"neg", opts, &mut p).unwrap());
    assert!(shard.zadd(ns, b"z1", 10.0, b"a", opts, &mut p).unwrap());
    assert!(!shard.zadd(ns, b"z1", 2.0, b"b", opts, &mut p).unwrap());

    let all = shard.zrange(ns, b"z1", 0, -1, &mut p).unwrap();
    assert_eq!(
        all,
        vec![
            (b"neg".to_vec(), -5.5),
            (b"b".to_vec(), 2.0),
            (b"a".to_vec(), 10.0),
        ]
    );
    let tail = shard.zrange(ns, b"z1", -2, -1, &mut p).unwrap();
    assert_eq!(tail.len(), 2);
    assert_eq!(tail[0].0, b"b");

    assert!(shard.zrem(ns, b"z1", b"b", &mut p).unwrap());
    assert_eq!(shard.zrange(ns, b"z1", 0, -1, &mut p).unwrap().len(), 2);
}

#[test]
fn queue_priority_delay_retry_dlq_fencing() {
    let mut shard = test_shard(4 * 1024 * 1024, 1_000);
    let ns = NsId(1);
    shard
        .register_namespace(ns_spec(1, NamespaceMode::Ephemeral, 2 * 1024 * 1024, 5_000))
        .unwrap();
    let mut p = NoopProbe;

    shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "work",
                dedup_key: None,
                priority: JobPriority::Low,
                delay_ms: 0,
                max_retries: 1,
                payload: b"low",
            },
            &mut p,
        )
        .unwrap();
    shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "work",
                dedup_key: None,
                priority: JobPriority::High,
                delay_ms: 0,
                max_retries: 1,
                payload: b"high",
            },
            &mut p,
        )
        .unwrap();
    shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "work",
                dedup_key: None,
                priority: JobPriority::Normal,
                delay_ms: 100,
                max_retries: 0,
                payload: b"delayed",
            },
            &mut p,
        )
        .unwrap();

    let first = shard.q_lease_job(ns, "work", 50, &mut p).unwrap().unwrap();
    assert_eq!(first.payload, b"high");
    let stale_token = first.fencing_token;

    shard.advance_manual_clock(50);
    let t1 = shard.tick();
    assert_eq!(t1.queue_leases_retried, 1);
    assert_eq!(t1.queue_delayed_ready, 0);

    assert!(matches!(
        shard.q_ack(
            QAckReq {
                ns_id: ns,
                queue: "work",
                job_id: first.job_id,
                fencing_token: stale_token,
                result: None,
                result_ttl_ms: 0,
            },
            &mut p,
        ),
        Err(MetatronError::FencingMismatch { .. })
    ));

    let retry = shard.q_lease_job(ns, "work", 50, &mut p).unwrap().unwrap();
    assert_eq!(retry.job_id, first.job_id);
    assert_eq!(retry.attempts, 1);
    assert!(retry.fencing_token > stale_token);

    assert!(matches!(
        shard.q_ack(
            QAckReq {
                ns_id: ns,
                queue: "work",
                job_id: retry.job_id,
                fencing_token: stale_token,
                result: None,
                result_ttl_ms: 0,
            },
            &mut p,
        ),
        Err(MetatronError::FencingMismatch { expected, actual })
            if expected == retry.fencing_token && actual == stale_token
    ));

    shard.advance_manual_clock(50);
    let t2 = shard.tick();
    assert_eq!(t2.queue_leases_dlq, 1);
    assert_eq!(t2.queue_delayed_ready, 1);

    let dlq = shard.q_dlq_peek(ns, "work", 10, &mut p).unwrap();
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].payload, b"high");
    assert_eq!(shard.q_dlq_requeue(ns, "work", 1, &mut p).unwrap(), 1);

    let stats = shard.q_stats(ns, "work", &mut p).unwrap();
    assert_eq!(stats.ready_high, 1);
    assert_eq!(stats.ready_normal, 1);
    assert_eq!(stats.ready_low, 1);
    assert_eq!(stats.dlq, 0);

    let leased_nack = shard.q_lease_job(ns, "work", 50, &mut p).unwrap().unwrap();
    assert!(
        shard
            .q_nack(
                ns,
                "work",
                leased_nack.job_id,
                leased_nack.fencing_token,
                25,
                &mut p
            )
            .unwrap()
    );
    assert_eq!(shard.q_stats(ns, "work", &mut p).unwrap().delayed, 1);
    shard.advance_manual_clock(25);
    assert_eq!(shard.tick().queue_delayed_ready, 1);
}

#[test]
fn queue_dedup_and_pressure() {
    let mut shard = test_shard(4 * 1024 * 1024, 1_000);
    let ns = NsId(1);
    shard
        .register_namespace(ns_spec(1, NamespaceMode::Ephemeral, 2 * 1024 * 1024, 5_000))
        .unwrap();
    let mut p = NoopProbe;

    let enq = shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "img",
                dedup_key: Some(b"job:abc"),
                priority: JobPriority::High,
                delay_ms: 0,
                max_retries: 1,
                payload: b"raw",
            },
            &mut p,
        )
        .unwrap();
    assert!(!enq.dedup_cache_hit);
    let leased = shard
        .q_lease_job(ns, "img", 1_000, &mut p)
        .unwrap()
        .unwrap();
    let ack = shard
        .q_ack(
            QAckReq {
                ns_id: ns,
                queue: "img",
                job_id: leased.job_id,
                fencing_token: leased.fencing_token,
                result: Some(b"done-bytes"),
                result_ttl_ms: 10_000,
            },
            &mut p,
        )
        .unwrap();
    assert!(ack.acked && ack.cached_result && !ack.cache_skipped_pressure);
    assert_eq!(shard.queue_used_bytes(), 0);

    let mut probe = ActiveOpProbe::shallow(0);
    let dedup = shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "img",
                dedup_key: Some(b"job:abc"),
                priority: JobPriority::High,
                delay_ms: 0,
                max_retries: 1,
                payload: b"raw-again",
            },
            &mut probe,
        )
        .unwrap();
    assert!(dedup.dedup_cache_hit);
    assert_eq!(dedup.job_id, JobId(0));
    assert_eq!(dedup.cached_result, Some(b"done-bytes".to_vec()));
    assert_eq!(shard.queue_used_bytes(), 0);
    assert_eq!(shard.metrics().dedup_cache_hits.load(Ordering::Relaxed), 1);
    assert!(probe.finish_report().dedup_hit);

    shard.pressure().apply_sample(95, 100);
    let under_p = shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "img",
                dedup_key: Some(b"job:xyz"),
                priority: JobPriority::Normal,
                delay_ms: 0,
                max_retries: 1,
                payload: b"still-works",
            },
            &mut p,
        )
        .unwrap();
    assert!(!under_p.dedup_cache_hit);
    assert!(shard.queue_used_bytes() > 0);

    let leased2 = shard
        .q_lease_job(ns, "img", 1_000, &mut p)
        .unwrap()
        .unwrap();
    let ack2 = shard
        .q_ack(
            QAckReq {
                ns_id: ns,
                queue: "img",
                job_id: leased2.job_id,
                fencing_token: leased2.fencing_token,
                result: Some(b"skip-cache"),
                result_ttl_ms: 10_000,
            },
            &mut p,
        )
        .unwrap();
    assert!(ack2.acked && !ack2.cached_result && ack2.cache_skipped_pressure);
    assert_eq!(
        shard.metrics().cache_pressure_skips.load(Ordering::Relaxed),
        1
    );
}

#[test]
fn snapshot_roundtrip() {
    let mut src = test_shard(4 * 1024 * 1024, 1_000);
    let ns = NsId(7);
    src.register_namespace(ns_spec(7, NamespaceMode::Ephemeral, 2 * 1024 * 1024, 5_000))
        .unwrap();
    let mut p = NoopProbe;
    src.set(ns, b"k", b"v", 10_000, false, &mut p).unwrap();
    src.hset(ns, b"h", b"f", b"hv", WriteOpts::default(), &mut p)
        .unwrap();
    src.zadd(ns, b"z", 3.5, b"m", WriteOpts::default(), &mut p)
        .unwrap();
    src.lease_acquire(ns, b"l", b"o1", 10_000, &mut p).unwrap();
    src.q_enqueue(
        QEnqueueReq {
            ns_id: ns,
            queue: "q1",
            dedup_key: Some(b"dk1"),
            priority: JobPriority::High,
            delay_ms: 0,
            max_retries: 2,
            payload: b"job1",
        },
        &mut p,
    )
    .unwrap();

    let exported = src.export_snapshot(Some(ns));
    let decoded: Vec<SnapshotItem> = exported
        .iter()
        .map(|it| SnapshotItem::decode(&it.encode()).unwrap())
        .collect();
    assert_eq!(exported, decoded);

    let mut dst = test_shard(4 * 1024 * 1024, 1_000);
    let count = dst.import_snapshot(&decoded).unwrap();
    assert_eq!(count, decoded.len());
    assert_eq!(dst.get(ns, b"k", &mut p).unwrap(), Some(b"v".to_vec()));
    assert_eq!(
        dst.hget(ns, b"h", b"f", &mut p).unwrap(),
        Some(b"hv".to_vec())
    );
    assert_eq!(
        dst.zrange(ns, b"z", 0, -1, &mut p).unwrap(),
        vec![(b"m".to_vec(), 3.5)]
    );
    let job = dst.q_lease_job(ns, "q1", 500, &mut p).unwrap().unwrap();
    assert_eq!(job.payload, b"job1");
    assert_eq!(job.dedup_key, Some(b"dk1".to_vec()));
}

#[test]
fn wal_durability_replay() {
    let dir = std::env::temp_dir().join(format!("metatron_engine_wal_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let writer = WalWriter::open(&dir, 0, IoPath::Posix, 64 * 1024, 1024 * 1024).unwrap();
    let pressure = Arc::new(MemoryPressureMonitor::default());
    let metrics = Arc::new(CoreMetricsShard::new());
    let mut shard = CoreShard::new_with_clock(
        0,
        4 * 1024 * 1024,
        CoreClock::new_manual(1_000),
        Some(writer),
        pressure,
        metrics,
    );

    let ns = NsId(3);
    shard
        .register_namespace(ns_spec(3, NamespaceMode::Durable, 2 * 1024 * 1024, 10_000))
        .unwrap();

    let mut probe = ActiveOpProbe::shallow(0);
    shard
        .set(ns, b"dk", b"dv", 10_000, false, &mut probe)
        .unwrap();
    let _ = probe.finish_report();

    let mut p = NoopProbe;
    shard
        .set(ns, b"temp", b"gone", 10_000, false, &mut p)
        .unwrap();
    shard.del(ns, b"temp", &mut p).unwrap();
    shard
        .hset(ns, b"dh", b"f1", b"v1", WriteOpts::default(), &mut p)
        .unwrap();
    shard
        .zadd(ns, b"dz", 1.5, b"m1", WriteOpts::default(), &mut p)
        .unwrap();
    let lease = shard
        .lease_acquire(ns, b"dl", b"w1", 5_000, &mut p)
        .unwrap();
    let enq = shard
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns,
                queue: "dq",
                dedup_key: Some(b"ddk"),
                priority: JobPriority::High,
                delay_ms: 0,
                max_retries: 2,
                payload: b"dp",
            },
            &mut p,
        )
        .unwrap();
    assert!(shard.metrics().uring_commits.load(Ordering::Relaxed) >= 7);
    assert!(shard.wal_last_lsn() >= 7);

    let (_max_lsn, records) = replay_dir(&dir).unwrap();
    let mut recovered = test_shard(4 * 1024 * 1024, 1_000);
    let applied = recovered.replay_wal(&records).unwrap();
    assert_eq!(applied, records.len());

    assert_eq!(
        recovered.get(ns, b"dk", &mut p).unwrap(),
        Some(b"dv".to_vec())
    );
    assert_eq!(recovered.get(ns, b"temp", &mut p).unwrap(), None);
    assert_eq!(
        recovered.hget(ns, b"dh", b"f1", &mut p).unwrap(),
        Some(b"v1".to_vec())
    );
    assert_eq!(
        recovered.zrange(ns, b"dz", 0, -1, &mut p).unwrap(),
        vec![(b"m1".to_vec(), 1.5)]
    );
    assert!(
        recovered
            .lease_renew(ns, b"dl", b"w1", lease.fencing_token, 5_000, &mut p)
            .unwrap()
    );
    let leased = recovered
        .q_lease_job(ns, "dq", 500, &mut p)
        .unwrap()
        .unwrap();
    assert_eq!(leased.job_id, enq.job_id);
    assert_eq!(leased.payload, b"dp");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bitmap_and_bitmask_ops_and_wal_recovery() {
    use metatron_core::BitOpKind;

    use crate::{BitMaskParams, MAX_BITMAP_BITS, eval_bitop};

    let dir = std::env::temp_dir().join(format!(
        "metatron-engine-bitmap-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let writer = WalWriter::open(&dir, 0, IoPath::Posix, 64 * 1024, 1024 * 1024).unwrap();
    let pressure = Arc::new(MemoryPressureMonitor::default());
    let metrics = Arc::new(CoreMetricsShard::new());
    let mut shard = CoreShard::new_with_clock(
        0,
        16 * 1024 * 1024,
        CoreClock::new_manual(1_000),
        Some(writer),
        Arc::clone(&pressure),
        metrics,
    );
    let ns = NsId(5);
    shard
        .register_namespace(NamespaceSpec {
            ns_id: ns,
            name: "bits".into(),
            mode: NamespaceMode::Durable,
            ram_limit_bytes: 8 * 1024 * 1024,
            default_ttl_ms: 60_000,
        })
        .unwrap();
    let mut p = NoopProbe;

    assert!(!shard.bit_get(ns, b"bm:1", 0, &mut p).unwrap());
    assert_eq!(shard.bit_count(ns, b"bm:1", 0, -1, &mut p).unwrap(), 0);
    assert_eq!(
        shard.bit_pos(ns, b"bm:1", true, 0, -1, &mut p).unwrap(),
        None
    );

    assert!(
        !shard
            .bit_set(ns, b"bm:1", 0, true, WriteOpts::default(), &mut p)
            .unwrap()
    );
    assert!(
        shard
            .bit_set(ns, b"bm:1", 0, true, WriteOpts::default(), &mut p)
            .unwrap()
    );
    assert!(
        !shard
            .bit_set(ns, b"bm:1", 130, true, WriteOpts::default(), &mut p)
            .unwrap()
    );
    assert!(shard.bit_get(ns, b"bm:1", 0, &mut p).unwrap());
    assert!(!shard.bit_get(ns, b"bm:1", 1, &mut p).unwrap());
    assert!(shard.bit_get(ns, b"bm:1", 130, &mut p).unwrap());
    assert_eq!(shard.bit_count(ns, b"bm:1", 0, -1, &mut p).unwrap(), 2);
    assert_eq!(shard.bit_count(ns, b"bm:1", 0, 0, &mut p).unwrap(), 1);
    assert_eq!(shard.bit_count(ns, b"bm:1", -1, -1, &mut p).unwrap(), 1);
    assert_eq!(
        shard.bit_pos(ns, b"bm:1", true, 0, -1, &mut p).unwrap(),
        Some(0)
    );
    assert_eq!(
        shard.bit_pos(ns, b"bm:1", true, 1, -1, &mut p).unwrap(),
        Some(130)
    );
    assert_eq!(
        shard.bit_pos(ns, b"bm:1", false, 0, -1, &mut p).unwrap(),
        Some(1)
    );

    assert!(
        shard
            .bit_set(
                ns,
                b"bm:1",
                MAX_BITMAP_BITS,
                true,
                WriteOpts::default(),
                &mut p
            )
            .is_err()
    );

    let m1 = shard
        .bit_mask(
            ns,
            b"flags:u1",
            BitMaskParams {
                byte_offset: 0,
                op: BitOpKind::Or,
                mask: &[0b0000_0101, 0b1000_0000],
                opts: WriteOpts {
                    ttl_ms: 0,
                    pinned: true,
                },
            },
            &mut p,
        )
        .unwrap();
    assert_eq!(m1.previous, vec![0, 0]);
    assert_eq!(m1.current, vec![0b0000_0101, 0b1000_0000]);
    assert_eq!(m1.popcount, 3);

    let m2 = shard
        .bit_mask(
            ns,
            b"flags:u1",
            BitMaskParams {
                byte_offset: 0,
                op: BitOpKind::AndNot,
                mask: &[0b0000_0001],
                opts: WriteOpts {
                    ttl_ms: 0,
                    pinned: true,
                },
            },
            &mut p,
        )
        .unwrap();
    assert_eq!(m2.previous, vec![0b0000_0101]);
    assert_eq!(m2.current, vec![0b0000_0100]);
    assert_eq!(m2.popcount, 2);

    let m3 = shard
        .bit_mask(
            ns,
            b"flags:u1",
            BitMaskParams {
                byte_offset: 1,
                op: BitOpKind::Xor,
                mask: &[0xFF],
                opts: WriteOpts {
                    ttl_ms: 0,
                    pinned: true,
                },
            },
            &mut p,
        )
        .unwrap();
    assert_eq!(m3.previous, vec![0x80]);
    assert_eq!(m3.current, vec![0x7F]);
    assert_eq!(m3.popcount, 8);

    let a = shard.bit_raw_get(ns, b"bm:1", &mut p).unwrap();
    let b = shard.bit_raw_get(ns, b"flags:u1", &mut p).unwrap();
    let union = eval_bitop(BitOpKind::Or, &[&a, &b]).unwrap();
    let (len, pop) = shard
        .bit_store_raw(ns, b"bm:union", &union, WriteOpts::default(), &mut p)
        .unwrap();
    assert_eq!(len, a.len() as u64);
    assert_eq!(pop, 10);

    let inv = eval_bitop(BitOpKind::Not, &[&[0x0F, 0xF0]]).unwrap();
    assert_eq!(inv, vec![0xF0, 0x0F]);
    let cleared = eval_bitop(BitOpKind::AndNot, &[&[0xFF, 0xAA], &[0x0F]]).unwrap();
    assert_eq!(cleared, vec![0xF0, 0xAA]);

    pressure.apply_sample(95, 100);
    assert!(matches!(
        shard.bit_set(ns, b"bm:blocked", 3, true, WriteOpts::default(), &mut p),
        Err(MetatronError::MemoryPressure(_))
    ));
    assert!(
        !shard
            .bit_set(
                ns,
                b"bm:pinned",
                3,
                true,
                WriteOpts {
                    ttl_ms: 0,
                    pinned: true
                },
                &mut p
            )
            .unwrap()
    );
    pressure.apply_sample(80, 100);

    shard
        .set(ns, b"plain_kv", b"hello", 10_000, false, &mut p)
        .unwrap();
    assert!(matches!(
        shard.bit_get(ns, b"plain_kv", 0, &mut p),
        Err(MetatronError::InvalidArgument(_))
    ));

    let now_ms = shard.now_ms();
    shard.wal_flush().unwrap();
    drop(shard);

    let (_, records) = replay_dir(&dir).unwrap();
    let mut recovered = test_shard(16 * 1024 * 1024, now_ms);
    let applied = recovered.replay_wal(&records).unwrap();
    assert_eq!(applied, records.len());
    assert!(recovered.bit_get(ns, b"bm:1", 130, &mut p).unwrap());
    assert_eq!(
        recovered.bit_count(ns, b"flags:u1", 0, -1, &mut p).unwrap(),
        8
    );
    assert_eq!(
        recovered.bit_count(ns, b"bm:union", 0, -1, &mut p).unwrap(),
        10
    );
    assert!(recovered.bit_get(ns, b"bm:pinned", 3, &mut p).unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bitmap_simd_large_lengths_match_reference() {
    use metatron_core::BitOpKind;

    use crate::{eval_bitop, popcount_bytes};

    for len in [
        0usize, 1, 7, 8, 31, 32, 33, 63, 64, 65, 127, 128, 129, 257, 1031,
    ] {
        let a: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
        let b: Vec<u8> = (0..len).map(|i| ((i * 71 + 5) & 0xFF) as u8).collect();

        let ref_pop_a: u64 = a.iter().map(|x| u64::from(x.count_ones())).sum();
        assert_eq!(popcount_bytes(&a), ref_pop_a, "popcount mismatch len={len}");

        let not_res = eval_bitop(BitOpKind::Not, &[&a]).unwrap();
        let ref_not: Vec<u8> = a.iter().map(|x| !x).collect();
        assert_eq!(not_res, ref_not, "NOT mismatch len={len}");

        for op in [
            BitOpKind::And,
            BitOpKind::Or,
            BitOpKind::Xor,
            BitOpKind::AndNot,
        ] {
            let got = eval_bitop(op, &[&a, &b]).unwrap();
            let exp: Vec<u8> = a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| match op {
                    BitOpKind::And => x & y,
                    BitOpKind::Or => x | y,
                    BitOpKind::Xor => x ^ y,
                    BitOpKind::AndNot => x & !y,
                    BitOpKind::Not => !x,
                })
                .collect();
            assert_eq!(got, exp, "bitop {op:?} mismatch len={len}");
        }
    }
}
