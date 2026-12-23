use metatron_core::{
    EntryKind, JobId, JobPriority, MetatronError, NamespaceMode, NamespaceSpec, NsId, QueueId,
    Result, route_key_core, route_queue_core,
};
use metatron_mem::{SlabHandle, TableSlot, TimerEntry, TimerKind};
use metatron_wal::{WalOp, WalRecord};

use crate::atomic::decode_lease_val;
use crate::queue::{DelayedJob, DlqJob, InFlightJob, ReadyJob};
use crate::shard::{CoreShard, is_slot_pinned, pack_tag_flags, unpack_entry_kind};

const SNAP_TAG_NAMESPACE: u8 = 0;
const SNAP_TAG_ENTRY: u8 = 1;
const SNAP_TAG_QUEUE_JOB: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SnapshotJobState {
    Ready = 0,
    Delayed = 1,
    InFlight = 2,
    Dlq = 3,
}

impl SnapshotJobState {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Ready),
            1 => Ok(Self::Delayed),
            2 => Ok(Self::InFlight),
            3 => Ok(Self::Dlq),
            _ => Err(MetatronError::CorruptData(format!(
                "unknown snapshot job state: {v}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotItem {
    Namespace(NamespaceSpec),
    Entry {
        ns_id: NsId,
        kind: EntryKind,
        pinned: bool,
        expire_ms: u64,
        key: Vec<u8>,
        val: Vec<u8>,
    },
    QueueJob {
        ns_id: NsId,
        queue: String,
        job_id: JobId,
        priority: JobPriority,
        state: SnapshotJobState,
        attempts: u32,
        max_retries: u32,
        timestamp_ms: u64,
        fencing_token: u64,
        dedup_key: Option<Vec<u8>>,
        payload: Vec<u8>,
    },
}

impl SnapshotItem {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Namespace(spec) => {
                buf.push(SNAP_TAG_NAMESPACE);
                buf.extend_from_slice(&spec.ns_id.0.to_le_bytes());
                buf.push(spec.mode as u8);
                buf.extend_from_slice(&spec.ram_limit_bytes.to_le_bytes());
                buf.extend_from_slice(&spec.default_ttl_ms.to_le_bytes());
                push_bytes_u16(&mut buf, spec.name.as_bytes());
            }
            Self::Entry {
                ns_id,
                kind,
                pinned,
                expire_ms,
                key,
                val,
            } => {
                buf.push(SNAP_TAG_ENTRY);
                buf.extend_from_slice(&ns_id.0.to_le_bytes());
                buf.push(*kind as u8);
                buf.push(u8::from(*pinned));
                buf.extend_from_slice(&expire_ms.to_le_bytes());
                push_bytes_u16(&mut buf, key);
                push_bytes_u32(&mut buf, val);
            }
            Self::QueueJob {
                ns_id,
                queue,
                job_id,
                priority,
                state,
                attempts,
                max_retries,
                timestamp_ms,
                fencing_token,
                dedup_key,
                payload,
            } => {
                buf.push(SNAP_TAG_QUEUE_JOB);
                buf.extend_from_slice(&ns_id.0.to_le_bytes());
                buf.extend_from_slice(&job_id.0.to_le_bytes());
                buf.push(*priority as u8);
                buf.push(*state as u8);
                buf.extend_from_slice(&attempts.to_le_bytes());
                buf.extend_from_slice(&max_retries.to_le_bytes());
                buf.extend_from_slice(&timestamp_ms.to_le_bytes());
                buf.extend_from_slice(&fencing_token.to_le_bytes());
                push_bytes_u16(&mut buf, queue.as_bytes());
                match dedup_key {
                    Some(dk) => {
                        buf.push(1);
                        push_bytes_u16(&mut buf, dk);
                    }
                    None => buf.push(0),
                }
                push_bytes_u32(&mut buf, payload);
            }
        }
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Cursor::new(bytes);
        let tag = r.read_u8()?;
        match tag {
            SNAP_TAG_NAMESPACE => {
                let ns_id = NsId(r.read_u32()?);
                let mode = NamespaceMode::from_u8(r.read_u8()?)?;
                let ram_limit_bytes = r.read_u64()?;
                let default_ttl_ms = r.read_u64()?;
                let name = r.read_string_u16()?;
                Ok(Self::Namespace(NamespaceSpec {
                    ns_id,
                    name,
                    mode,
                    ram_limit_bytes,
                    default_ttl_ms,
                }))
            }
            SNAP_TAG_ENTRY => {
                let ns_id = NsId(r.read_u32()?);
                let kind = EntryKind::from_u8(r.read_u8()?)?;
                let pinned = r.read_bool()?;
                let expire_ms = r.read_u64()?;
                let key = r.read_bytes_u16()?.to_vec();
                let val = r.read_bytes_u32()?.to_vec();
                Ok(Self::Entry {
                    ns_id,
                    kind,
                    pinned,
                    expire_ms,
                    key,
                    val,
                })
            }
            SNAP_TAG_QUEUE_JOB => {
                let ns_id = NsId(r.read_u32()?);
                let job_id = JobId(r.read_u64()?);
                let priority = JobPriority::from_u8(r.read_u8()?)?;
                let state = SnapshotJobState::from_u8(r.read_u8()?)?;
                let attempts = r.read_u32()?;
                let max_retries = r.read_u32()?;
                let timestamp_ms = r.read_u64()?;
                let fencing_token = r.read_u64()?;
                let queue = r.read_string_u16()?;
                let has_dk = r.read_bool()?;
                let dedup_key = if has_dk {
                    Some(r.read_bytes_u16()?.to_vec())
                } else {
                    None
                };
                let payload = r.read_bytes_u32()?.to_vec();
                Ok(Self::QueueJob {
                    ns_id,
                    queue,
                    job_id,
                    priority,
                    state,
                    attempts,
                    max_retries,
                    timestamp_ms,
                    fencing_token,
                    dedup_key,
                    payload,
                })
            }
            _ => Err(MetatronError::CorruptData(format!(
                "unknown snapshot tag: {tag}"
            ))),
        }
    }
}

impl CoreShard {
    pub fn export_snapshot(&self, ns_filter: Option<NsId>) -> Vec<SnapshotItem> {
        self.export_snapshot_filtered(ns_filter, false)
    }

    pub fn export_durable_snapshot(&self, ns_filter: Option<NsId>) -> Vec<SnapshotItem> {
        self.export_snapshot_filtered(ns_filter, true)
    }

    fn export_snapshot_filtered(
        &self,
        ns_filter: Option<NsId>,
        durable_only: bool,
    ) -> Vec<SnapshotItem> {
        let now_ms = self.clock.now_ms();
        let mut items = Vec::new();

        let mut specs: Vec<&NamespaceSpec> = self
            .namespaces
            .values()
            .filter(|s| {
                ns_filter.is_none_or(|f| f == s.ns_id)
                    && (!durable_only || s.mode == NamespaceMode::Durable)
            })
            .collect();
        specs.sort_by_key(|s| s.ns_id);
        for spec in specs {
            items.push(SnapshotItem::Namespace(spec.clone()));
        }

        for slot in self.table.iter_live_slots(now_ms) {
            let ns_id = NsId(slot.ns_id);
            if ns_filter.is_some_and(|f| f != ns_id) {
                continue;
            }
            if durable_only
                && self
                    .namespaces
                    .get(&ns_id)
                    .is_none_or(|s| s.mode != NamespaceMode::Durable)
            {
                continue;
            }
            let Ok(kind) = unpack_entry_kind(slot.tag_flags) else {
                continue;
            };
            let Some((key, val)) = self
                .cache_arena
                .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
            else {
                continue;
            };
            items.push(SnapshotItem::Entry {
                ns_id,
                kind,
                pinned: is_slot_pinned(slot.tag_flags),
                expire_ms: slot.expire_ms,
                key: key.to_vec(),
                val: val.to_vec(),
            });
        }

        let mut qkeys: Vec<(NsId, QueueId)> = self
            .queues
            .keys()
            .copied()
            .filter(|(nid, _)| {
                ns_filter.is_none_or(|f| f == *nid)
                    && (!durable_only
                        || self
                            .namespaces
                            .get(nid)
                            .is_some_and(|s| s.mode == NamespaceMode::Durable))
            })
            .collect();
        qkeys.sort();

        for (ns_id, qid) in qkeys {
            let Some(q) = self.queues.get(&(ns_id, qid)) else {
                continue;
            };
            for ring in &q.ready {
                for &job_id in ring {
                    if let Some(job) = q.ready_jobs.get(&job_id) {
                        let (dedup_key, payload) = self.read_queue_slab(
                            job.slab_handle,
                            job.has_dedup_key,
                            job.dedup_key_len,
                        );
                        items.push(SnapshotItem::QueueJob {
                            ns_id,
                            queue: q.name.clone(),
                            job_id: job.job_id,
                            priority: job.priority,
                            state: SnapshotJobState::Ready,
                            attempts: job.attempts,
                            max_retries: job.max_retries,
                            timestamp_ms: 0,
                            fencing_token: 0,
                            dedup_key,
                            payload,
                        });
                    }
                }
            }
            for job in q.delayed.values() {
                let (dedup_key, payload) =
                    self.read_queue_slab(job.slab_handle, job.has_dedup_key, job.dedup_key_len);
                items.push(SnapshotItem::QueueJob {
                    ns_id,
                    queue: q.name.clone(),
                    job_id: job.job_id,
                    priority: job.priority,
                    state: SnapshotJobState::Delayed,
                    attempts: job.attempts,
                    max_retries: job.max_retries,
                    timestamp_ms: job.ready_at_ms,
                    fencing_token: 0,
                    dedup_key,
                    payload,
                });
            }
            for job in q.inflight.values() {
                let (dedup_key, payload) =
                    self.read_queue_slab(job.slab_handle, job.has_dedup_key, job.dedup_key_len);
                items.push(SnapshotItem::QueueJob {
                    ns_id,
                    queue: q.name.clone(),
                    job_id: job.job_id,
                    priority: job.priority,
                    state: SnapshotJobState::InFlight,
                    attempts: job.attempts,
                    max_retries: job.max_retries,
                    timestamp_ms: job.lease_expire_ms,
                    fencing_token: job.fencing_token,
                    dedup_key,
                    payload,
                });
            }
            for job in &q.dlq {
                let (dedup_key, payload) =
                    self.read_queue_slab(job.slab_handle, job.has_dedup_key, job.dedup_key_len);
                items.push(SnapshotItem::QueueJob {
                    ns_id,
                    queue: q.name.clone(),
                    job_id: job.job_id,
                    priority: job.priority,
                    state: SnapshotJobState::Dlq,
                    attempts: job.attempts,
                    max_retries: job.max_retries,
                    timestamp_ms: job.failed_at_ms,
                    fencing_token: 0,
                    dedup_key,
                    payload,
                });
            }
        }

        items
    }

    pub fn import_snapshot(&mut self, items: &[SnapshotItem]) -> Result<usize> {
        let now_ms = self.clock.now_ms();
        let mut imported = 0usize;

        for item in items {
            match item {
                SnapshotItem::Namespace(spec) => {
                    spec.validate()?;
                    self.namespaces.insert(spec.ns_id, spec.clone());
                    imported += 1;
                }
                SnapshotItem::Entry {
                    ns_id,
                    kind,
                    pinned,
                    expire_ms,
                    key,
                    val,
                } => {
                    if *expire_ms != 0 && *expire_ms <= now_ms {
                        continue;
                    }
                    if *kind == EntryKind::Lease
                        && let Ok((tok, _)) = decode_lease_val(val)
                    {
                        self.bump_fencing_token(tok);
                    }
                    self.apply_cache_entry_direct(*ns_id, *kind, *pinned, *expire_ms, key, val)?;
                    imported += 1;
                }
                SnapshotItem::QueueJob {
                    ns_id,
                    queue,
                    job_id,
                    priority,
                    state,
                    attempts,
                    max_retries,
                    timestamp_ms,
                    fencing_token,
                    dedup_key,
                    payload,
                } => {
                    let (_, ram_limit, _) = self.ns_spec(*ns_id)?;
                    let dk_bytes = dedup_key.as_deref().unwrap_or(&[]);
                    let handle = self
                        .queue_arena
                        .alloc(*ns_id, ram_limit, dk_bytes, payload)?;
                    self.bump_job_seq(*job_id);
                    if *fencing_token > 0 {
                        self.bump_fencing_token(*fencing_token);
                    }
                    let queue_id = self.ensure_queue(*ns_id, queue);
                    let has_dedup_key = dedup_key.is_some();
                    let dedup_key_len = dk_bytes.len() as u16;
                    if let Some(q) = self.queues.get_mut(&(*ns_id, queue_id)) {
                        match state {
                            SnapshotJobState::Ready => q.push_ready(ReadyJob {
                                job_id: *job_id,
                                priority: *priority,
                                attempts: *attempts,
                                max_retries: *max_retries,
                                has_dedup_key,
                                dedup_key_len,
                                slab_handle: handle,
                            }),
                            SnapshotJobState::Delayed => {
                                q.delayed.insert(
                                    *job_id,
                                    DelayedJob {
                                        job_id: *job_id,
                                        priority: *priority,
                                        attempts: *attempts,
                                        max_retries: *max_retries,
                                        ready_at_ms: *timestamp_ms,
                                        has_dedup_key,
                                        dedup_key_len,
                                        slab_handle: handle,
                                    },
                                );
                                self.wheel.schedule(TimerEntry {
                                    expire_ms: *timestamp_ms,
                                    ns_id: *ns_id,
                                    kind: TimerKind::QueueDelay,
                                    target_id: job_id.0,
                                    aux: queue_id.0 as u64,
                                });
                            }
                            SnapshotJobState::InFlight => {
                                q.inflight.insert(
                                    *job_id,
                                    InFlightJob {
                                        job_id: *job_id,
                                        priority: *priority,
                                        attempts: *attempts,
                                        max_retries: *max_retries,
                                        fencing_token: *fencing_token,
                                        lease_expire_ms: *timestamp_ms,
                                        has_dedup_key,
                                        dedup_key_len,
                                        slab_handle: handle,
                                    },
                                );
                                self.wheel.schedule(TimerEntry {
                                    expire_ms: *timestamp_ms,
                                    ns_id: *ns_id,
                                    kind: TimerKind::QueueLease,
                                    target_id: job_id.0,
                                    aux: *fencing_token,
                                });
                            }
                            SnapshotJobState::Dlq => q.dlq.push_back(DlqJob {
                                job_id: *job_id,
                                priority: *priority,
                                attempts: *attempts,
                                max_retries: *max_retries,
                                failed_at_ms: *timestamp_ms,
                                has_dedup_key,
                                dedup_key_len,
                                slab_handle: handle,
                            }),
                        }
                    }
                    self.job_queues.insert(*job_id, (*ns_id, queue_id));
                    imported += 1;
                }
            }
        }
        Ok(imported)
    }
}

/// Compute the exact local core shard that owns `rec` on a node with `shard_count` cores.
/// Returns `None` for shard-wide metadata records (`WalOp::NsSpec`) that must be replayed on all cores.
pub fn route_wal_record_core(rec: &WalRecord, shard_count: usize) -> Option<usize> {
    let n = shard_count.max(1);
    let mut r = Cursor::new(&rec.payload);
    match rec.op {
        WalOp::NsSpec => None,
        WalOp::KvSet => {
            let _ = r.read_bool().ok()?;
            let _ = r.read_u64().ok()?;
            let key = r.read_bytes_u16().ok()?;
            Some(route_key_core(rec.ns_id, key, n))
        }
        WalOp::KvDel => {
            let key = r.read_bytes_u16().ok()?;
            Some(route_key_core(rec.ns_id, key, n))
        }
        WalOp::RateLimit => {
            let _ = r.read_u64().ok()?;
            let key = r.read_bytes_u16().ok()?;
            Some(route_key_core(rec.ns_id, key, n))
        }
        WalOp::Lease => {
            let sub = r.read_u8().ok()?;
            if sub == 0 {
                let _ = r.read_u64().ok()?;
                let _ = r.read_u64().ok()?;
            }
            let key = r.read_bytes_u16().ok()?;
            Some(route_key_core(rec.ns_id, key, n))
        }
        WalOp::HashOp | WalOp::ZSetOp | WalOp::BitmapOp => {
            let sub = r.read_u8().ok()?;
            if sub == 0 {
                let _ = r.read_bool().ok()?;
                let _ = r.read_u64().ok()?;
            }
            let key = r.read_bytes_u16().ok()?;
            Some(route_key_core(rec.ns_id, key, n))
        }
        WalOp::QEnqueue => {
            let _ = r.read_u64().ok()?;
            let _ = r.read_u8().ok()?;
            let _ = r.read_u64().ok()?;
            let _ = r.read_u32().ok()?;
            let queue = r.read_bytes_u16().ok()?;
            Some(route_queue_core(rec.ns_id, queue, n))
        }
        WalOp::QLease => {
            let _ = r.read_u64().ok()?;
            let _ = r.read_u64().ok()?;
            let _ = r.read_u64().ok()?;
            let queue = r.read_bytes_u16().ok()?;
            Some(route_queue_core(rec.ns_id, queue, n))
        }
        WalOp::QAck => {
            let _ = r.read_u64().ok()?;
            let queue = r.read_bytes_u16().ok()?;
            Some(route_queue_core(rec.ns_id, queue, n))
        }
        WalOp::QNack | WalOp::QDlq => {
            let _ = r.read_u64().ok()?;
            let _ = r.read_u32().ok()?;
            let _ = r.read_u64().ok()?;
            let queue = r.read_bytes_u16().ok()?;
            Some(route_queue_core(rec.ns_id, queue, n))
        }
    }
}

impl CoreShard {
    pub fn replay_wal(&mut self, records: &[WalRecord]) -> Result<usize> {
        let now_ms = self.clock.now_ms();
        let mut applied = 0usize;

        for rec in records {
            let mut r = Cursor::new(&rec.payload);
            match rec.op {
                WalOp::NsSpec => {
                    let sub = r.read_u8()?;
                    if sub == 0 {
                        let mode = NamespaceMode::from_u8(r.read_u8()?)?;
                        let ram_limit_bytes = r.read_u64()?;
                        let default_ttl_ms = r.read_u64()?;
                        let name = r.read_string_u16()?;
                        let spec = NamespaceSpec {
                            ns_id: rec.ns_id,
                            name,
                            mode,
                            ram_limit_bytes,
                            default_ttl_ms,
                        };
                        spec.validate()?;
                        self.namespaces.insert(rec.ns_id, spec);
                    } else if sub == 1 {
                        self.drop_namespace_local(rec.ns_id);
                    } else {
                        return Err(MetatronError::CorruptData(format!(
                            "unknown wal ns sub-op: {sub}"
                        )));
                    }
                }
                WalOp::KvSet => {
                    let pinned = r.read_bool()?;
                    let expire_ms = r.read_u64()?;
                    let key = r.read_bytes_u16()?;
                    let val = r.read_bytes_u32()?;
                    if self.namespaces.contains_key(&rec.ns_id)
                        && (expire_ms == 0 || expire_ms > now_ms)
                    {
                        self.apply_cache_entry_direct(
                            rec.ns_id,
                            EntryKind::Kv,
                            pinned,
                            expire_ms,
                            key,
                            val,
                        )?;
                    }
                }
                WalOp::KvDel => {
                    let key = r.read_bytes_u16()?;
                    self.remove_cache_entry_direct(rec.ns_id, key);
                }
                WalOp::RateLimit => {
                    let expire_ms = r.read_u64()?;
                    let key = r.read_bytes_u16()?;
                    let state = r.read_exact(16)?;
                    if self.namespaces.contains_key(&rec.ns_id)
                        && (expire_ms == 0 || expire_ms > now_ms)
                    {
                        self.apply_cache_entry_direct(
                            rec.ns_id,
                            EntryKind::RateLimit,
                            true,
                            expire_ms,
                            key,
                            state,
                        )?;
                    }
                }
                WalOp::Lease => {
                    let sub = r.read_u8()?;
                    if sub == 0 {
                        let expire_ms = r.read_u64()?;
                        let token = r.read_u64()?;
                        let key = r.read_bytes_u16()?;
                        let owner = r.read_bytes_u16()?;
                        self.bump_fencing_token(token);
                        if self.namespaces.contains_key(&rec.ns_id)
                            && (expire_ms == 0 || expire_ms > now_ms)
                        {
                            let val = crate::atomic::encode_lease_val(token, owner);
                            self.apply_cache_entry_direct(
                                rec.ns_id,
                                EntryKind::Lease,
                                true,
                                expire_ms,
                                key,
                                &val,
                            )?;
                        }
                    } else if sub == 1 {
                        let key = r.read_bytes_u16()?;
                        self.remove_cache_entry_direct(rec.ns_id, key);
                    } else {
                        return Err(MetatronError::CorruptData(format!(
                            "unknown wal lease sub-op: {sub}"
                        )));
                    }
                }
                WalOp::HashOp => {
                    let sub = r.read_u8()?;
                    if sub == 0 {
                        let pinned = r.read_bool()?;
                        let expire_ms = r.read_u64()?;
                        let key = r.read_bytes_u16()?;
                        let packed = r.read_bytes_u32()?;
                        if self.namespaces.contains_key(&rec.ns_id)
                            && (expire_ms == 0 || expire_ms > now_ms)
                        {
                            self.apply_cache_entry_direct(
                                rec.ns_id,
                                EntryKind::Hash,
                                pinned,
                                expire_ms,
                                key,
                                packed,
                            )?;
                        }
                    } else if sub == 1 {
                        let key = r.read_bytes_u16()?;
                        self.remove_cache_entry_direct(rec.ns_id, key);
                    } else {
                        return Err(MetatronError::CorruptData(format!(
                            "unknown wal hash sub-op: {sub}"
                        )));
                    }
                }
                WalOp::ZSetOp => {
                    let sub = r.read_u8()?;
                    if sub == 0 {
                        let pinned = r.read_bool()?;
                        let expire_ms = r.read_u64()?;
                        let key = r.read_bytes_u16()?;
                        let packed = r.read_bytes_u32()?;
                        if self.namespaces.contains_key(&rec.ns_id)
                            && (expire_ms == 0 || expire_ms > now_ms)
                        {
                            self.apply_cache_entry_direct(
                                rec.ns_id,
                                EntryKind::ZSet,
                                pinned,
                                expire_ms,
                                key,
                                packed,
                            )?;
                        }
                    } else if sub == 1 {
                        let key = r.read_bytes_u16()?;
                        self.remove_cache_entry_direct(rec.ns_id, key);
                    } else {
                        return Err(MetatronError::CorruptData(format!(
                            "unknown wal zset sub-op: {sub}"
                        )));
                    }
                }
                WalOp::BitmapOp => {
                    let sub = r.read_u8()?;
                    if sub == 0 {
                        let pinned = r.read_bool()?;
                        let expire_ms = r.read_u64()?;
                        let key = r.read_bytes_u16()?;
                        let packed = r.read_bytes_u32()?;
                        if self.namespaces.contains_key(&rec.ns_id)
                            && (expire_ms == 0 || expire_ms > now_ms)
                        {
                            self.apply_cache_entry_direct(
                                rec.ns_id,
                                EntryKind::Bitmap,
                                pinned,
                                expire_ms,
                                key,
                                packed,
                            )?;
                        }
                    } else if sub == 1 {
                        let key = r.read_bytes_u16()?;
                        self.remove_cache_entry_direct(rec.ns_id, key);
                    } else {
                        return Err(MetatronError::CorruptData(format!(
                            "unknown wal bitmap sub-op: {sub}"
                        )));
                    }
                }
                WalOp::QEnqueue => {
                    let job_id = JobId(r.read_u64()?);
                    let priority = JobPriority::from_u8(r.read_u8()?)?;
                    let ready_at_ms = r.read_u64()?;
                    let max_retries = r.read_u32()?;
                    let queue = r.read_string_u16()?;
                    let has_dk = r.read_bool()?;
                    let dk = if has_dk { r.read_bytes_u16()? } else { &[] };
                    let payload = r.read_bytes_u32()?;
                    self.bump_job_seq(job_id);
                    if let Ok((_, ram_limit, _)) = self.ns_spec(rec.ns_id) {
                        let handle = self.queue_arena.alloc(rec.ns_id, ram_limit, dk, payload)?;
                        let qid = self.ensure_queue(rec.ns_id, &queue);
                        if let Some(q) = self.queues.get_mut(&(rec.ns_id, qid)) {
                            if ready_at_ms > now_ms {
                                q.delayed.insert(
                                    job_id,
                                    DelayedJob {
                                        job_id,
                                        priority,
                                        attempts: 0,
                                        max_retries,
                                        ready_at_ms,
                                        has_dedup_key: has_dk,
                                        dedup_key_len: dk.len() as u16,
                                        slab_handle: handle,
                                    },
                                );
                                self.wheel.schedule(TimerEntry {
                                    expire_ms: ready_at_ms,
                                    ns_id: rec.ns_id,
                                    kind: TimerKind::QueueDelay,
                                    target_id: job_id.0,
                                    aux: qid.0 as u64,
                                });
                            } else {
                                q.push_ready(ReadyJob {
                                    job_id,
                                    priority,
                                    attempts: 0,
                                    max_retries,
                                    has_dedup_key: has_dk,
                                    dedup_key_len: dk.len() as u16,
                                    slab_handle: handle,
                                });
                            }
                        }
                        self.job_queues.insert(job_id, (rec.ns_id, qid));
                    }
                }
                WalOp::QLease => {
                    let job_id = JobId(r.read_u64()?);
                    let fencing_token = r.read_u64()?;
                    let lease_expire_ms = r.read_u64()?;
                    let queue = r.read_string_u16()?;
                    self.bump_fencing_token(fencing_token);
                    if let Some(&qid) = self.queue_ids.get(&(rec.ns_id, queue))
                        && let Some(q) = self.queues.get_mut(&(rec.ns_id, qid))
                    {
                        let popped = q.ready_jobs.remove(&job_id).or_else(|| {
                            q.delayed.remove(&job_id).map(|d| ReadyJob {
                                job_id: d.job_id,
                                priority: d.priority,
                                attempts: d.attempts,
                                max_retries: d.max_retries,
                                has_dedup_key: d.has_dedup_key,
                                dedup_key_len: d.dedup_key_len,
                                slab_handle: d.slab_handle,
                            })
                        });
                        if let Some(job) = popped {
                            q.inflight.insert(
                                job_id,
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
                            self.wheel.schedule(TimerEntry {
                                expire_ms: lease_expire_ms,
                                ns_id: rec.ns_id,
                                kind: TimerKind::QueueLease,
                                target_id: job_id.0,
                                aux: fencing_token,
                            });
                        }
                    }
                }
                WalOp::QAck => {
                    let job_id = JobId(r.read_u64()?);
                    let queue = r.read_string_u16()?;
                    if let Some(&qid) = self.queue_ids.get(&(rec.ns_id, queue))
                        && let Some(q) = self.queues.get_mut(&(rec.ns_id, qid))
                        && let Some(handle) = q.remove_any_job(job_id)
                    {
                        self.queue_arena.free(rec.ns_id, handle);
                        self.job_queues.remove(&job_id);
                    }
                }
                WalOp::QNack => {
                    let job_id = JobId(r.read_u64()?);
                    let attempts = r.read_u32()?;
                    let ready_at_ms = r.read_u64()?;
                    let queue = r.read_string_u16()?;
                    if let Some(&qid) = self.queue_ids.get(&(rec.ns_id, queue))
                        && let Some(q) = self.queues.get_mut(&(rec.ns_id, qid))
                    {
                        let popped = q
                            .inflight
                            .remove(&job_id)
                            .map(|j| {
                                (
                                    j.priority,
                                    j.max_retries,
                                    j.has_dedup_key,
                                    j.dedup_key_len,
                                    j.slab_handle,
                                )
                            })
                            .or_else(|| {
                                let pos = q.dlq.iter().position(|d| d.job_id == job_id)?;
                                let d = q.dlq.remove(pos)?;
                                Some((
                                    d.priority,
                                    d.max_retries,
                                    d.has_dedup_key,
                                    d.dedup_key_len,
                                    d.slab_handle,
                                ))
                            });
                        if let Some((priority, max_retries, has_dk, dk_len, handle)) = popped {
                            if ready_at_ms > now_ms {
                                q.delayed.insert(
                                    job_id,
                                    DelayedJob {
                                        job_id,
                                        priority,
                                        attempts,
                                        max_retries,
                                        ready_at_ms,
                                        has_dedup_key: has_dk,
                                        dedup_key_len: dk_len,
                                        slab_handle: handle,
                                    },
                                );
                                self.wheel.schedule(TimerEntry {
                                    expire_ms: ready_at_ms,
                                    ns_id: rec.ns_id,
                                    kind: TimerKind::QueueDelay,
                                    target_id: job_id.0,
                                    aux: qid.0 as u64,
                                });
                            } else {
                                q.push_ready(ReadyJob {
                                    job_id,
                                    priority,
                                    attempts,
                                    max_retries,
                                    has_dedup_key: has_dk,
                                    dedup_key_len: dk_len,
                                    slab_handle: handle,
                                });
                            }
                        }
                    }
                }
                WalOp::QDlq => {
                    let job_id = JobId(r.read_u64()?);
                    let attempts = r.read_u32()?;
                    let failed_at_ms = r.read_u64()?;
                    let queue = r.read_string_u16()?;
                    if let Some(&qid) = self.queue_ids.get(&(rec.ns_id, queue))
                        && let Some(q) = self.queues.get_mut(&(rec.ns_id, qid))
                        && let Some(job) = q.inflight.remove(&job_id)
                    {
                        q.dlq.push_back(DlqJob {
                            job_id,
                            priority: job.priority,
                            attempts,
                            max_retries: job.max_retries,
                            failed_at_ms,
                            has_dedup_key: job.has_dedup_key,
                            dedup_key_len: job.dedup_key_len,
                            slab_handle: job.slab_handle,
                        });
                    }
                }
            }
            applied += 1;
        }
        Ok(applied)
    }

    fn apply_cache_entry_direct(
        &mut self,
        ns_id: NsId,
        kind: EntryKind,
        pinned: bool,
        expire_ms: u64,
        key: &[u8],
        val: &[u8],
    ) -> Result<()> {
        let (_, ram_limit, _) = self.ns_spec(ns_id)?;
        if let Some(old) = self.table.remove(&self.cache_arena, ns_id, key) {
            self.cache_arena.free(ns_id, SlabHandle(old.slab_handle));
        }
        let handle = self.cache_arena.alloc(ns_id, ram_limit, key, val)?;
        let slot = TableSlot {
            ns_id: ns_id.0,
            tag_flags: pack_tag_flags(kind, pinned),
            key_len: key.len() as u16,
            slab_handle: handle.0,
            expire_ms,
        };
        let _ = self.table.insert_or_update(&self.cache_arena, slot, key);
        if expire_ms > 0 {
            self.wheel.schedule(TimerEntry {
                expire_ms,
                ns_id,
                kind: TimerKind::KvExpire,
                target_id: handle.0,
                aux: 0,
            });
        }
        Ok(())
    }

    fn remove_cache_entry_direct(&mut self, ns_id: NsId, key: &[u8]) {
        if let Some(old) = self.table.remove(&self.cache_arena, ns_id, key) {
            self.cache_arena.free(ns_id, SlabHandle(old.slab_handle));
        }
    }

    fn read_queue_slab(
        &self,
        handle: SlabHandle,
        has_dedup_key: bool,
        dedup_key_len: u16,
    ) -> (Option<Vec<u8>>, Vec<u8>) {
        self.queue_arena
            .get(handle, dedup_key_len as usize)
            .map(|(dk, pl)| {
                let d = if has_dedup_key {
                    Some(dk.to_vec())
                } else {
                    None
                };
                (d, pl.to_vec())
            })
            .unwrap_or((None, Vec::new()))
    }

    #[inline]
    fn bump_fencing_token(&mut self, token: u64) {
        if token >= self.next_fencing_token {
            self.next_fencing_token = token.saturating_add(1).max(1);
        }
    }

    #[inline]
    fn bump_job_seq(&mut self, job_id: JobId) {
        let seq = job_id.0 & 0x0000_FFFF_FFFF_FFFF;
        if seq >= self.next_job_seq {
            self.next_job_seq = seq.saturating_add(1).max(1);
        }
    }
}

#[inline]
fn push_bytes_u16(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

#[inline]
fn push_bytes_u32(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

pub(crate) fn encode_wal_ns_register(buf: &mut Vec<u8>, spec: &NamespaceSpec) {
    buf.push(0);
    buf.push(spec.mode as u8);
    buf.extend_from_slice(&spec.ram_limit_bytes.to_le_bytes());
    buf.extend_from_slice(&spec.default_ttl_ms.to_le_bytes());
    push_bytes_u16(buf, spec.name.as_bytes());
}

pub(crate) fn encode_wal_ns_drop(buf: &mut Vec<u8>) {
    buf.push(1);
}

pub(crate) fn encode_wal_kv_set(
    buf: &mut Vec<u8>,
    pinned: bool,
    expire_ms: u64,
    key: &[u8],
    val: &[u8],
) {
    buf.push(u8::from(pinned));
    buf.extend_from_slice(&expire_ms.to_le_bytes());
    push_bytes_u16(buf, key);
    push_bytes_u32(buf, val);
}

pub(crate) fn encode_wal_bitmap_set(
    buf: &mut Vec<u8>,
    pinned: bool,
    expire_ms: u64,
    key: &[u8],
    bytes: &[u8],
) {
    buf.push(0);
    buf.push(u8::from(pinned));
    buf.extend_from_slice(&expire_ms.to_le_bytes());
    push_bytes_u16(buf, key);
    push_bytes_u32(buf, bytes);
}

pub(crate) fn encode_wal_kv_del(buf: &mut Vec<u8>, key: &[u8]) {
    push_bytes_u16(buf, key);
}

pub(crate) fn encode_wal_rate_limit(
    buf: &mut Vec<u8>,
    expire_ms: u64,
    key: &[u8],
    state: &[u8; 16],
) {
    buf.extend_from_slice(&expire_ms.to_le_bytes());
    push_bytes_u16(buf, key);
    buf.extend_from_slice(state);
}

pub(crate) fn encode_wal_lease_set(
    buf: &mut Vec<u8>,
    expire_ms: u64,
    fencing_token: u64,
    key: &[u8],
    owner: &[u8],
) {
    buf.push(0);
    buf.extend_from_slice(&expire_ms.to_le_bytes());
    buf.extend_from_slice(&fencing_token.to_le_bytes());
    push_bytes_u16(buf, key);
    push_bytes_u16(buf, owner);
}

pub(crate) fn encode_wal_lease_release(buf: &mut Vec<u8>, key: &[u8]) {
    buf.push(1);
    push_bytes_u16(buf, key);
}

pub(crate) fn encode_wal_hash_set(
    buf: &mut Vec<u8>,
    pinned: bool,
    expire_ms: u64,
    key: &[u8],
    packed: &[u8],
) {
    buf.push(0);
    buf.push(u8::from(pinned));
    buf.extend_from_slice(&expire_ms.to_le_bytes());
    push_bytes_u16(buf, key);
    push_bytes_u32(buf, packed);
}

pub(crate) fn encode_wal_hash_del(buf: &mut Vec<u8>, key: &[u8]) {
    buf.push(1);
    push_bytes_u16(buf, key);
}

pub(crate) fn encode_wal_zset_set(
    buf: &mut Vec<u8>,
    pinned: bool,
    expire_ms: u64,
    key: &[u8],
    packed: &[u8],
) {
    buf.push(0);
    buf.push(u8::from(pinned));
    buf.extend_from_slice(&expire_ms.to_le_bytes());
    push_bytes_u16(buf, key);
    push_bytes_u32(buf, packed);
}

pub(crate) fn encode_wal_zset_del(buf: &mut Vec<u8>, key: &[u8]) {
    buf.push(1);
    push_bytes_u16(buf, key);
}

pub(crate) struct WalQEnqueue<'a> {
    pub job_id: JobId,
    pub priority: JobPriority,
    pub ready_at_ms: u64,
    pub max_retries: u32,
    pub queue: &'a str,
    pub dedup_key: Option<&'a [u8]>,
    pub payload: &'a [u8],
}

pub(crate) fn encode_wal_q_enqueue(buf: &mut Vec<u8>, rec: WalQEnqueue<'_>) {
    buf.extend_from_slice(&rec.job_id.0.to_le_bytes());
    buf.push(rec.priority as u8);
    buf.extend_from_slice(&rec.ready_at_ms.to_le_bytes());
    buf.extend_from_slice(&rec.max_retries.to_le_bytes());
    push_bytes_u16(buf, rec.queue.as_bytes());
    match rec.dedup_key {
        Some(dk) => {
            buf.push(1);
            push_bytes_u16(buf, dk);
        }
        None => buf.push(0),
    }
    push_bytes_u32(buf, rec.payload);
}

pub(crate) fn encode_wal_q_lease(
    buf: &mut Vec<u8>,
    job_id: JobId,
    fencing_token: u64,
    lease_expire_ms: u64,
    queue: &str,
) {
    buf.extend_from_slice(&job_id.0.to_le_bytes());
    buf.extend_from_slice(&fencing_token.to_le_bytes());
    buf.extend_from_slice(&lease_expire_ms.to_le_bytes());
    push_bytes_u16(buf, queue.as_bytes());
}

pub(crate) fn encode_wal_q_ack(buf: &mut Vec<u8>, job_id: JobId, queue: &str) {
    buf.extend_from_slice(&job_id.0.to_le_bytes());
    push_bytes_u16(buf, queue.as_bytes());
}

pub(crate) fn encode_wal_q_nack(
    buf: &mut Vec<u8>,
    job_id: JobId,
    attempts: u32,
    ready_at_ms: u64,
    queue: &str,
) {
    buf.extend_from_slice(&job_id.0.to_le_bytes());
    buf.extend_from_slice(&attempts.to_le_bytes());
    buf.extend_from_slice(&ready_at_ms.to_le_bytes());
    push_bytes_u16(buf, queue.as_bytes());
}

pub(crate) fn encode_wal_q_dlq(
    buf: &mut Vec<u8>,
    job_id: JobId,
    attempts: u32,
    failed_at_ms: u64,
    queue: &str,
) {
    buf.extend_from_slice(&job_id.0.to_le_bytes());
    buf.extend_from_slice(&attempts.to_le_bytes());
    buf.extend_from_slice(&failed_at_ms.to_le_bytes());
    push_bytes_u16(buf, queue.as_bytes());
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    fn read_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| MetatronError::CorruptData("binary cursor overflow".into()))?;
        if end > self.data.len() {
            return Err(MetatronError::CorruptData(
                "truncated binary payload".into(),
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_exact(1)?[0])
    }

    #[inline]
    fn read_bool(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(MetatronError::CorruptData(format!("invalid bool: {v}"))),
        }
    }

    #[inline]
    fn read_u16(&mut self) -> Result<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
    }

    #[inline]
    fn read_bytes_u16(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u16()? as usize;
        self.read_exact(len)
    }

    #[inline]
    fn read_bytes_u32(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_exact(len)
    }

    #[inline]
    fn read_string_u16(&mut self) -> Result<String> {
        let bytes = self.read_bytes_u16()?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| MetatronError::CorruptData("invalid utf8 string".into()))
    }
}
