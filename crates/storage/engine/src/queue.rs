use std::collections::VecDeque;
use std::sync::atomic::Ordering;

use ahash::RandomState;
use hashbrown::HashMap;
use metatron_core::{
    EntryKind, JobId, JobPriority, MetatronError, NamespaceMode, NsId, QueueId, Result,
};
use metatron_mem::{SlabHandle, TimerEntry, TimerKind};
use metatron_observability::OpProbe;
use metatron_wal::WalOp;

use crate::shard::{CacheWrite, CoreShard, FastMap, LeaseTimeoutOutcome, unpack_entry_kind};
use crate::snapshot::{
    WalQEnqueue, encode_wal_kv_set, encode_wal_q_ack, encode_wal_q_dlq, encode_wal_q_enqueue,
    encode_wal_q_lease, encode_wal_q_nack,
};

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReadyJob {
    pub job_id: JobId,
    pub priority: JobPriority,
    pub attempts: u32,
    pub max_retries: u32,
    pub has_dedup_key: bool,
    pub dedup_key_len: u16,
    pub slab_handle: SlabHandle,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct InFlightJob {
    pub job_id: JobId,
    pub priority: JobPriority,
    pub attempts: u32,
    pub max_retries: u32,
    pub fencing_token: u64,
    pub lease_expire_ms: u64,
    pub has_dedup_key: bool,
    pub dedup_key_len: u16,
    pub slab_handle: SlabHandle,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DelayedJob {
    pub job_id: JobId,
    pub priority: JobPriority,
    pub attempts: u32,
    pub max_retries: u32,
    pub ready_at_ms: u64,
    pub has_dedup_key: bool,
    pub dedup_key_len: u16,
    pub slab_handle: SlabHandle,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DlqJob {
    pub job_id: JobId,
    pub priority: JobPriority,
    pub attempts: u32,
    pub max_retries: u32,
    pub failed_at_ms: u64,
    pub has_dedup_key: bool,
    pub dedup_key_len: u16,
    pub slab_handle: SlabHandle,
}

pub struct WorkQueue {
    pub(crate) id: QueueId,
    pub(crate) name: String,
    pub(crate) ready: [VecDeque<JobId>; 3],
    pub(crate) ready_jobs: FastMap<JobId, ReadyJob>,
    pub(crate) inflight: FastMap<JobId, InFlightJob>,
    pub(crate) delayed: FastMap<JobId, DelayedJob>,
    pub(crate) dlq: VecDeque<DlqJob>,
}

impl WorkQueue {
    pub(crate) fn new(id: QueueId, name: String) -> Self {
        Self {
            id,
            name,
            ready: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            ready_jobs: HashMap::with_hasher(RandomState::new()),
            inflight: HashMap::with_hasher(RandomState::new()),
            delayed: HashMap::with_hasher(RandomState::new()),
            dlq: VecDeque::new(),
        }
    }

    #[inline]
    pub fn ready_len(&self) -> usize {
        self.ready_jobs.len()
    }

    #[inline]
    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    #[inline]
    pub fn delayed_len(&self) -> usize {
        self.delayed.len()
    }

    #[inline]
    pub fn dlq_len(&self) -> usize {
        self.dlq.len()
    }

    pub(crate) fn push_ready(&mut self, job: ReadyJob) {
        let id = job.job_id;
        let prio_idx = job.priority.as_index();
        self.ready_jobs.insert(id, job);
        self.ready[prio_idx].push_back(id);
    }

    pub(crate) fn pop_ready(&mut self) -> Option<ReadyJob> {
        for ring in &mut self.ready {
            while let Some(job_id) = ring.pop_front() {
                if let Some(job) = self.ready_jobs.remove(&job_id) {
                    return Some(job);
                }
            }
        }
        None
    }

    pub(crate) fn drain_all_handles(self) -> Vec<(JobId, SlabHandle)> {
        let mut out = Vec::with_capacity(
            self.ready_jobs.len() + self.inflight.len() + self.delayed.len() + self.dlq.len(),
        );
        for (id, j) in self.ready_jobs {
            out.push((id, j.slab_handle));
        }
        for (id, j) in self.inflight {
            out.push((id, j.slab_handle));
        }
        for (id, j) in self.delayed {
            out.push((id, j.slab_handle));
        }
        for j in self.dlq {
            out.push((j.job_id, j.slab_handle));
        }
        out
    }

    pub(crate) fn has_non_inflight_job(&self, job_id: JobId) -> bool {
        self.ready_jobs.contains_key(&job_id)
            || self.delayed.contains_key(&job_id)
            || self.dlq.iter().any(|d| d.job_id == job_id)
    }

    pub(crate) fn remove_any_job(&mut self, job_id: JobId) -> Option<SlabHandle> {
        if let Some(j) = self.inflight.remove(&job_id) {
            return Some(j.slab_handle);
        }
        if let Some(j) = self.ready_jobs.remove(&job_id) {
            return Some(j.slab_handle);
        }
        if let Some(j) = self.delayed.remove(&job_id) {
            return Some(j.slab_handle);
        }
        if let Some(pos) = self.dlq.iter().position(|d| d.job_id == job_id)
            && let Some(j) = self.dlq.remove(pos)
        {
            return Some(j.slab_handle);
        }
        None
    }
}

#[derive(Debug, Clone, Copy)]
pub struct QEnqueueReq<'a> {
    pub ns_id: NsId,
    pub queue: &'a str,
    pub dedup_key: Option<&'a [u8]>,
    pub priority: JobPriority,
    pub delay_ms: u64,
    pub max_retries: u32,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QEnqueueOutcome {
    pub job_id: JobId,
    pub dedup_cache_hit: bool,
    pub cached_result: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
pub struct QAckReq<'a> {
    pub ns_id: NsId,
    pub queue: &'a str,
    pub job_id: JobId,
    pub fencing_token: u64,
    pub result: Option<&'a [u8]>,
    pub result_ttl_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QAckOutcome {
    pub acked: bool,
    pub cached_result: bool,
    pub cache_skipped_pressure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QLeasedJob {
    pub job_id: JobId,
    pub fencing_token: u64,
    pub priority: JobPriority,
    pub attempts: u32,
    pub max_retries: u32,
    pub lease_expire_ms: u64,
    pub dedup_key: Option<Vec<u8>>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QDlqEntry {
    pub job_id: JobId,
    pub priority: JobPriority,
    pub attempts: u32,
    pub max_retries: u32,
    pub failed_at_ms: u64,
    pub dedup_key: Option<Vec<u8>>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QStats {
    pub queue_id: QueueId,
    pub name: String,
    pub ready_high: usize,
    pub ready_normal: usize,
    pub ready_low: usize,
    pub inflight: usize,
    pub delayed: usize,
    pub dlq: usize,
}

impl CoreShard {
    pub fn q_enqueue<P: OpProbe>(
        &mut self,
        req: QEnqueueReq<'_>,
        probe: &mut P,
    ) -> Result<QEnqueueOutcome> {
        let (mode, ram_limit, _) = self.ns_spec(req.ns_id)?;
        if req.queue.is_empty() || req.queue.len() > u16::MAX as usize {
            return Err(MetatronError::InvalidArgument(
                "queue name must be 1..=65535 bytes".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.queue_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        if let Some(dk) = req.dedup_key {
            if dk.is_empty() || dk.len() > u16::MAX as usize {
                return Err(MetatronError::InvalidArgument(
                    "dedup_key must be 1..=65535 bytes".into(),
                ));
            }
            probe.add_simd_probe_steps(1);
            if let Some(slot) = self.lookup_live_slot(req.ns_id, dk, now_ms)
                && unpack_entry_kind(slot.tag_flags)? == EntryKind::Kv
                && let Some((_, val)) = self
                    .cache_arena
                    .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
            {
                probe.set_dedup_hit(true);
                self.metrics
                    .dedup_cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(QEnqueueOutcome {
                    job_id: JobId(0),
                    dedup_cache_hit: true,
                    cached_result: Some(val.to_vec()),
                });
            }
        }

        let dk_bytes = req.dedup_key.unwrap_or(&[]);
        let handle = match self
            .queue_arena
            .alloc(req.ns_id, ram_limit, dk_bytes, req.payload)
        {
            Ok(h) => h,
            Err(MetatronError::QuotaExceeded(msg)) => {
                self.metrics
                    .quota_exceeded_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(MetatronError::QuotaExceeded(msg));
            }
            Err(e) => return Err(e),
        };

        let job_id = self.alloc_job_id();
        let ready_at_ms = if req.delay_ms > 0 {
            now_ms.saturating_add(req.delay_ms)
        } else {
            0
        };

        if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_q_enqueue(
                &mut self.wal_buf,
                WalQEnqueue {
                    job_id,
                    priority: req.priority,
                    ready_at_ms,
                    max_retries: req.max_retries,
                    queue: req.queue,
                    dedup_key: req.dedup_key,
                    payload: req.payload,
                },
            );
            if let Err(e) = self.commit_wal_buf(req.ns_id, WalOp::QEnqueue, probe) {
                self.queue_arena.free(req.ns_id, handle);
                return Err(e);
            }
        }

        let queue_id = self.ensure_queue(req.ns_id, req.queue);
        let has_dedup_key = req.dedup_key.is_some();
        let dedup_key_len = dk_bytes.len() as u16;
        if let Some(q) = self.queues.get_mut(&(req.ns_id, queue_id)) {
            if req.delay_ms > 0 {
                q.delayed.insert(
                    job_id,
                    DelayedJob {
                        job_id,
                        priority: req.priority,
                        attempts: 0,
                        max_retries: req.max_retries,
                        ready_at_ms,
                        has_dedup_key,
                        dedup_key_len,
                        slab_handle: handle,
                    },
                );
                self.wheel.schedule(TimerEntry {
                    expire_ms: ready_at_ms,
                    ns_id: req.ns_id,
                    kind: TimerKind::QueueDelay,
                    target_id: job_id.0,
                    aux: queue_id.0 as u64,
                });
            } else {
                q.push_ready(ReadyJob {
                    job_id,
                    priority: req.priority,
                    attempts: 0,
                    max_retries: req.max_retries,
                    has_dedup_key,
                    dedup_key_len,
                    slab_handle: handle,
                });
            }
        }
        self.job_queues.insert(job_id, (req.ns_id, queue_id));
        probe.add_slab_alloc_bytes((dk_bytes.len() + req.payload.len()) as u32);

        Ok(QEnqueueOutcome {
            job_id,
            dedup_cache_hit: false,
            cached_result: None,
        })
    }

    pub fn q_lease_job<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        queue: &str,
        visibility_ms: u64,
        probe: &mut P,
    ) -> Result<Option<QLeasedJob>> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if queue.is_empty() || visibility_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "queue name must be non-empty and visibility_ms > 0".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.queue_ops_total.fetch_add(1, Ordering::Relaxed);

        let Some(&queue_id) = self.queue_ids.get(&(ns_id, queue.to_string())) else {
            return Ok(None);
        };
        let Some(job) = self
            .queues
            .get_mut(&(ns_id, queue_id))
            .and_then(WorkQueue::pop_ready)
        else {
            return Ok(None);
        };

        let now_ms = self.clock.now_ms();
        let fencing_token = self.alloc_fencing_token();
        let lease_expire_ms = now_ms.saturating_add(visibility_ms);

        if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_q_lease(
                &mut self.wal_buf,
                job.job_id,
                fencing_token,
                lease_expire_ms,
                queue,
            );
            if let Err(e) = self.commit_wal_buf(ns_id, WalOp::QLease, probe) {
                if let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) {
                    q.push_ready(job);
                }
                return Err(e);
            }
        }

        let (dedup_key, payload) = self
            .queue_arena
            .get(job.slab_handle, job.dedup_key_len as usize)
            .map(|(dk, pl)| {
                let d = if job.has_dedup_key {
                    Some(dk.to_vec())
                } else {
                    None
                };
                (d, pl.to_vec())
            })
            .ok_or_else(|| MetatronError::CorruptData("missing job slab payload".into()))?;

        if let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) {
            q.inflight.insert(
                job.job_id,
                InFlightJob {
                    job_id: job.job_id,
                    priority: job.priority,
                    attempts: job.attempts,
                    max_retries: job.max_retries,
                    fencing_token,
                    lease_expire_ms,
                    has_dedup_key: job.has_dedup_key,
                    dedup_key_len: job.dedup_key_len,
                    slab_handle: job.slab_handle,
                },
            );
        }
        self.wheel.schedule(TimerEntry {
            expire_ms: lease_expire_ms,
            ns_id,
            kind: TimerKind::QueueLease,
            target_id: job.job_id.0,
            aux: fencing_token,
        });

        Ok(Some(QLeasedJob {
            job_id: job.job_id,
            fencing_token,
            priority: job.priority,
            attempts: job.attempts,
            max_retries: job.max_retries,
            lease_expire_ms,
            dedup_key,
            payload,
        }))
    }

    pub fn q_ack<P: OpProbe>(&mut self, req: QAckReq<'_>, probe: &mut P) -> Result<QAckOutcome> {
        let (mode, _, default_ttl_ms) = self.ns_spec(req.ns_id)?;
        if req.queue.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "queue name must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.queue_ops_total.fetch_add(1, Ordering::Relaxed);

        let Some(&queue_id) = self.queue_ids.get(&(req.ns_id, req.queue.to_string())) else {
            return Err(MetatronError::NotFound(format!(
                "queue not found: {}",
                req.queue
            )));
        };
        let inflight = {
            let Some(q) = self.queues.get(&(req.ns_id, queue_id)) else {
                return Err(MetatronError::NotFound(format!(
                    "queue not found: {}",
                    req.queue
                )));
            };
            match q.inflight.get(&req.job_id) {
                Some(&job) => {
                    if job.fencing_token != req.fencing_token {
                        return Err(MetatronError::FencingMismatch {
                            expected: job.fencing_token,
                            actual: req.fencing_token,
                        });
                    }
                    job
                }
                None => {
                    if q.has_non_inflight_job(req.job_id) {
                        return Err(MetatronError::FencingMismatch {
                            expected: 0,
                            actual: req.fencing_token,
                        });
                    }
                    return Err(MetatronError::NotFound(format!(
                        "job not inflight: {}",
                        req.job_id.0
                    )));
                }
            }
        };

        let dedup_key = if inflight.has_dedup_key {
            self.queue_arena
                .get(inflight.slab_handle, inflight.dedup_key_len as usize)
                .map(|(dk, _)| dk.to_vec())
        } else {
            None
        };

        if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_q_ack(&mut self.wal_buf, req.job_id, req.queue);
            self.commit_wal_buf(req.ns_id, WalOp::QAck, probe)?;
        }

        if let Some(q) = self.queues.get_mut(&(req.ns_id, queue_id)) {
            q.inflight.remove(&req.job_id);
        }
        self.job_queues.remove(&req.job_id);
        self.queue_arena.free(req.ns_id, inflight.slab_handle);

        let (Some(result_bytes), Some(dk)) = (req.result, dedup_key) else {
            return Ok(QAckOutcome {
                acked: true,
                cached_result: false,
                cache_skipped_pressure: false,
            });
        };

        let admitted = self.pressure.cache_admit();
        probe.set_cache_admit(admitted);
        if !admitted {
            self.metrics
                .cache_pressure_skips
                .fetch_add(1, Ordering::Relaxed);
            return Ok(QAckOutcome {
                acked: true,
                cached_result: false,
                cache_skipped_pressure: true,
            });
        }

        let now_ms = self.clock.now_ms();
        let ttl = if req.result_ttl_ms > 0 {
            req.result_ttl_ms
        } else {
            default_ttl_ms
        };
        let expire_ms = now_ms.saturating_add(ttl);
        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_kv_set(&mut self.wal_buf, false, expire_ms, &dk, result_bytes);
            Some(WalOp::KvSet)
        } else {
            None
        };

        match self.store_cache_entry(
            CacheWrite {
                ns_id: req.ns_id,
                key: &dk,
                val: result_bytes,
                kind: EntryKind::Kv,
                pinned: false,
                expire_ms,
                wal_op,
            },
            probe,
        ) {
            Ok(_) => Ok(QAckOutcome {
                acked: true,
                cached_result: true,
                cache_skipped_pressure: false,
            }),
            Err(MetatronError::QuotaExceeded(_)) => Ok(QAckOutcome {
                acked: true,
                cached_result: false,
                cache_skipped_pressure: true,
            }),
            Err(MetatronError::MemoryPressure(_)) => {
                self.metrics
                    .cache_pressure_skips
                    .fetch_add(1, Ordering::Relaxed);
                Ok(QAckOutcome {
                    acked: true,
                    cached_result: false,
                    cache_skipped_pressure: true,
                })
            }
            Err(e) => Err(e),
        }
    }

    pub fn q_nack<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        queue: &str,
        job_id: JobId,
        fencing_token: u64,
        delay_ms: u64,
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if queue.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "queue name must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.queue_ops_total.fetch_add(1, Ordering::Relaxed);

        let Some(&queue_id) = self.queue_ids.get(&(ns_id, queue.to_string())) else {
            return Err(MetatronError::NotFound(format!("queue not found: {queue}")));
        };
        let inflight = {
            let Some(q) = self.queues.get(&(ns_id, queue_id)) else {
                return Err(MetatronError::NotFound(format!("queue not found: {queue}")));
            };
            match q.inflight.get(&job_id) {
                Some(&job) => {
                    if job.fencing_token != fencing_token {
                        return Err(MetatronError::FencingMismatch {
                            expected: job.fencing_token,
                            actual: fencing_token,
                        });
                    }
                    job
                }
                None => {
                    if q.has_non_inflight_job(job_id) {
                        return Err(MetatronError::FencingMismatch {
                            expected: 0,
                            actual: fencing_token,
                        });
                    }
                    return Err(MetatronError::NotFound(format!(
                        "job not inflight: {}",
                        job_id.0
                    )));
                }
            }
        };

        let now_ms = self.clock.now_ms();
        let next_attempts = inflight.attempts.saturating_add(1);
        let will_retry = inflight.attempts < inflight.max_retries;

        if will_retry {
            let ready_at_ms = if delay_ms > 0 {
                now_ms.saturating_add(delay_ms)
            } else {
                0
            };
            if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_q_nack(&mut self.wal_buf, job_id, next_attempts, ready_at_ms, queue);
                self.commit_wal_buf(ns_id, WalOp::QNack, probe)?;
            }
            if let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) {
                q.inflight.remove(&job_id);
                if delay_ms > 0 {
                    q.delayed.insert(
                        job_id,
                        DelayedJob {
                            job_id,
                            priority: inflight.priority,
                            attempts: next_attempts,
                            max_retries: inflight.max_retries,
                            ready_at_ms,
                            has_dedup_key: inflight.has_dedup_key,
                            dedup_key_len: inflight.dedup_key_len,
                            slab_handle: inflight.slab_handle,
                        },
                    );
                    self.wheel.schedule(TimerEntry {
                        expire_ms: ready_at_ms,
                        ns_id,
                        kind: TimerKind::QueueDelay,
                        target_id: job_id.0,
                        aux: queue_id.0 as u64,
                    });
                } else {
                    q.push_ready(ReadyJob {
                        job_id,
                        priority: inflight.priority,
                        attempts: next_attempts,
                        max_retries: inflight.max_retries,
                        has_dedup_key: inflight.has_dedup_key,
                        dedup_key_len: inflight.dedup_key_len,
                        slab_handle: inflight.slab_handle,
                    });
                }
            }
            Ok(true)
        } else {
            if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_q_dlq(&mut self.wal_buf, job_id, next_attempts, now_ms, queue);
                self.commit_wal_buf(ns_id, WalOp::QDlq, probe)?;
            }
            if let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) {
                q.inflight.remove(&job_id);
                q.dlq.push_back(DlqJob {
                    job_id,
                    priority: inflight.priority,
                    attempts: next_attempts,
                    max_retries: inflight.max_retries,
                    failed_at_ms: now_ms,
                    has_dedup_key: inflight.has_dedup_key,
                    dedup_key_len: inflight.dedup_key_len,
                    slab_handle: inflight.slab_handle,
                });
            }
            Ok(false)
        }
    }

    pub fn q_dlq_peek<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        queue: &str,
        limit: usize,
        probe: &mut P,
    ) -> Result<Vec<QDlqEntry>> {
        let _ = self.ns_spec(ns_id)?;
        if queue.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "queue name must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.queue_ops_total.fetch_add(1, Ordering::Relaxed);

        let Some(&queue_id) = self.queue_ids.get(&(ns_id, queue.to_string())) else {
            return Ok(Vec::new());
        };
        let Some(q) = self.queues.get(&(ns_id, queue_id)) else {
            return Ok(Vec::new());
        };

        let mut out = Vec::with_capacity(limit.min(q.dlq.len()));
        for job in q.dlq.iter().take(limit) {
            let (dedup_key, payload) = self
                .queue_arena
                .get(job.slab_handle, job.dedup_key_len as usize)
                .map(|(dk, pl)| {
                    let d = if job.has_dedup_key {
                        Some(dk.to_vec())
                    } else {
                        None
                    };
                    (d, pl.to_vec())
                })
                .unwrap_or((None, Vec::new()));
            out.push(QDlqEntry {
                job_id: job.job_id,
                priority: job.priority,
                attempts: job.attempts,
                max_retries: job.max_retries,
                failed_at_ms: job.failed_at_ms,
                dedup_key,
                payload,
            });
        }
        Ok(out)
    }

    pub fn q_dlq_requeue<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        queue: &str,
        count: usize,
        probe: &mut P,
    ) -> Result<usize> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if queue.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "queue name must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.queue_ops_total.fetch_add(1, Ordering::Relaxed);

        let Some(&queue_id) = self.queue_ids.get(&(ns_id, queue.to_string())) else {
            return Ok(0);
        };
        let mut requeued = 0usize;
        for _ in 0..count {
            let Some(job) = self
                .queues
                .get_mut(&(ns_id, queue_id))
                .and_then(|q| q.dlq.pop_front())
            else {
                break;
            };
            if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_q_nack(&mut self.wal_buf, job.job_id, 0, 0, queue);
                if let Err(e) = self.commit_wal_buf(ns_id, WalOp::QNack, probe) {
                    if let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) {
                        q.dlq.push_front(job);
                    }
                    return Err(e);
                }
            }
            if let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) {
                q.push_ready(ReadyJob {
                    job_id: job.job_id,
                    priority: job.priority,
                    attempts: 0,
                    max_retries: job.max_retries,
                    has_dedup_key: job.has_dedup_key,
                    dedup_key_len: job.dedup_key_len,
                    slab_handle: job.slab_handle,
                });
            }
            requeued += 1;
        }
        Ok(requeued)
    }

    pub fn q_stats<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        queue: &str,
        probe: &mut P,
    ) -> Result<QStats> {
        let _ = self.ns_spec(ns_id)?;
        if queue.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "queue name must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.queue_ops_total.fetch_add(1, Ordering::Relaxed);

        let Some(&queue_id) = self.queue_ids.get(&(ns_id, queue.to_string())) else {
            return Ok(QStats {
                queue_id: QueueId(0),
                name: queue.to_string(),
                ..QStats::default()
            });
        };
        let Some(q) = self.queues.get(&(ns_id, queue_id)) else {
            return Ok(QStats {
                queue_id: QueueId(0),
                name: queue.to_string(),
                ..QStats::default()
            });
        };

        let mut ready_high = 0usize;
        let mut ready_normal = 0usize;
        let mut ready_low = 0usize;
        for job in q.ready_jobs.values() {
            match job.priority {
                JobPriority::High => ready_high += 1,
                JobPriority::Normal => ready_normal += 1,
                JobPriority::Low => ready_low += 1,
            }
        }
        Ok(QStats {
            queue_id: q.id,
            name: q.name.clone(),
            ready_high,
            ready_normal,
            ready_low,
            inflight: q.inflight.len(),
            delayed: q.delayed.len(),
            dlq: q.dlq.len(),
        })
    }

    pub(crate) fn promote_delayed_job(
        &mut self,
        ns_id: NsId,
        queue_id: QueueId,
        job_id: JobId,
        now_ms: u64,
    ) -> bool {
        let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) else {
            return false;
        };
        let Some(&delayed) = q.delayed.get(&job_id) else {
            return false;
        };
        if delayed.ready_at_ms > now_ms {
            return false;
        }
        q.delayed.remove(&job_id);
        q.push_ready(ReadyJob {
            job_id: delayed.job_id,
            priority: delayed.priority,
            attempts: delayed.attempts,
            max_retries: delayed.max_retries,
            has_dedup_key: delayed.has_dedup_key,
            dedup_key_len: delayed.dedup_key_len,
            slab_handle: delayed.slab_handle,
        });
        true
    }

    pub(crate) fn expire_queue_lease(
        &mut self,
        ns_id: NsId,
        job_id: JobId,
        fencing_token: u64,
        now_ms: u64,
    ) -> LeaseTimeoutOutcome {
        let Some(&(owner_ns, queue_id)) = self.job_queues.get(&job_id) else {
            return LeaseTimeoutOutcome::Ignored;
        };
        if owner_ns != ns_id {
            return LeaseTimeoutOutcome::Ignored;
        }

        let (inflight, queue_name) = {
            let Some(q) = self.queues.get(&(ns_id, queue_id)) else {
                return LeaseTimeoutOutcome::Ignored;
            };
            let Some(&job) = q.inflight.get(&job_id) else {
                return LeaseTimeoutOutcome::Ignored;
            };
            if job.fencing_token != fencing_token || job.lease_expire_ms > now_ms {
                return LeaseTimeoutOutcome::Ignored;
            }
            (job, q.name.clone())
        };

        let durable = self
            .namespaces
            .get(&ns_id)
            .is_some_and(|spec| spec.mode == NamespaceMode::Durable);
        let next_attempts = inflight.attempts.saturating_add(1);
        let will_retry = inflight.attempts < inflight.max_retries;

        if will_retry {
            if durable {
                self.wal_buf.clear();
                encode_wal_q_nack(&mut self.wal_buf, job_id, next_attempts, 0, &queue_name);
                let _ = self.commit_wal_buf_noop(ns_id, WalOp::QNack);
            }
            if let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) {
                q.inflight.remove(&job_id);
                q.push_ready(ReadyJob {
                    job_id: inflight.job_id,
                    priority: inflight.priority,
                    attempts: next_attempts,
                    max_retries: inflight.max_retries,
                    has_dedup_key: inflight.has_dedup_key,
                    dedup_key_len: inflight.dedup_key_len,
                    slab_handle: inflight.slab_handle,
                });
            }
            LeaseTimeoutOutcome::Retried
        } else {
            if durable {
                self.wal_buf.clear();
                encode_wal_q_dlq(
                    &mut self.wal_buf,
                    job_id,
                    next_attempts,
                    now_ms,
                    &queue_name,
                );
                let _ = self.commit_wal_buf_noop(ns_id, WalOp::QDlq);
            }
            if let Some(q) = self.queues.get_mut(&(ns_id, queue_id)) {
                q.inflight.remove(&job_id);
                q.dlq.push_back(DlqJob {
                    job_id: inflight.job_id,
                    priority: inflight.priority,
                    attempts: next_attempts,
                    max_retries: inflight.max_retries,
                    failed_at_ms: now_ms,
                    has_dedup_key: inflight.has_dedup_key,
                    dedup_key_len: inflight.dedup_key_len,
                    slab_handle: inflight.slab_handle,
                });
            }
            LeaseTimeoutOutcome::Dlq
        }
    }
}
