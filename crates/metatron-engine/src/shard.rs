use std::mem;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use ahash::RandomState;
use hashbrown::HashMap;
use metatron_core::{
    CoreClock, EntryKind, JobId, MetatronError, NamespaceMode, NamespaceSpec, NsId, QueueId,
    Result, align_up, encode_fencing_token,
};
use metatron_mem::{
    HierarchicalTimingWheel, LARGE_CLASS, MemoryPressureMonitor, SIZE_CLASSES, ShardTable,
    SlabArena, SlabHandle, TableSlot, TimerEntry, TimerKind, size_class_for,
};
use metatron_observability::{CoreMetricsShard, OpProbe};
use metatron_wal::{WalOp, WalWriter};

use crate::queue::WorkQueue;
use crate::snapshot::{encode_wal_ns_drop, encode_wal_ns_register};

pub(crate) type FastMap<K, V> = HashMap<K, V, RandomState>;

pub(crate) const TAG_KIND_MASK: u16 = 0x000F;
pub(crate) const TAG_FLAG_PINNED: u16 = 1 << 8;
const OS_PAGE_SIZE: usize = 4096;

#[inline]
pub(crate) fn pack_tag_flags(kind: EntryKind, pinned: bool) -> u16 {
    let base = (kind as u16) & TAG_KIND_MASK;
    if pinned { base | TAG_FLAG_PINNED } else { base }
}

#[inline]
pub(crate) fn unpack_entry_kind(tag_flags: u16) -> Result<EntryKind> {
    EntryKind::from_u8((tag_flags & TAG_KIND_MASK) as u8)
}

#[inline]
pub(crate) fn is_slot_pinned(tag_flags: u16) -> bool {
    (tag_flags & TAG_FLAG_PINNED) != 0
}

#[inline]
pub(crate) fn charge_bytes_for(key_len: usize, val_len: usize) -> Option<u64> {
    let total = key_len.checked_add(val_len)?;
    let class = size_class_for(total)?;
    if class == LARGE_CLASS {
        Some(align_up(total, OS_PAGE_SIZE) as u64)
    } else {
        Some(SIZE_CLASSES[class as usize] as u64)
    }
}

#[inline]
pub(crate) fn estimate_handle_charge(arena: &SlabArena, handle: SlabHandle, key_len: usize) -> u64 {
    let class = handle.class();
    if class < LARGE_CLASS {
        return SIZE_CLASSES[class as usize] as u64;
    }
    if let Some((k, v)) = arena.get(handle, key_len) {
        return align_up(k.len() + v.len(), OS_PAGE_SIZE) as u64;
    }
    0
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NsRuntimeStats {
    pub ns_id: NsId,
    pub name: String,
    pub mode: NamespaceMode,
    pub ram_limit_bytes: u64,
    pub default_ttl_ms: u64,
    pub cache_used_bytes: u64,
    pub queue_used_bytes: u64,
    pub key_count: usize,
    pub queue_count: usize,
    pub ready_jobs: usize,
    pub inflight_jobs: usize,
    pub delayed_jobs: usize,
    pub dlq_jobs: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TickSummary {
    pub now_ms: u64,
    pub timers_fired: usize,
    pub kv_expired: usize,
    pub queue_delayed_ready: usize,
    pub queue_leases_retried: usize,
    pub queue_leases_dlq: usize,
    pub reclaimed_pages: usize,
}

pub struct CoreShard {
    pub(crate) core_id: usize,
    pub(crate) clock: CoreClock,
    pub(crate) cache_arena: SlabArena,
    pub(crate) queue_arena: SlabArena,
    pub(crate) table: ShardTable,
    pub(crate) wheel: HierarchicalTimingWheel,
    pub(crate) wal: Option<WalWriter>,
    pub(crate) pressure: Arc<MemoryPressureMonitor>,
    pub(crate) metrics: Arc<CoreMetricsShard>,
    pub(crate) namespaces: FastMap<NsId, NamespaceSpec>,
    pub(crate) queues: FastMap<(NsId, QueueId), WorkQueue>,
    pub(crate) queue_ids: FastMap<(NsId, String), QueueId>,
    pub(crate) job_queues: FastMap<JobId, (NsId, QueueId)>,
    pub(crate) next_queue_id: u32,
    pub(crate) next_job_seq: u64,
    pub(crate) fencing_epoch: u64,
    pub(crate) next_fencing_token: u64,
    pub(crate) capture_wal: bool,
    pub(crate) wal_defer_commit: bool,
    pub(crate) wal_partition: u16,
    pub(crate) next_repl_lsn: u64,
    pub(crate) captured_wal: Vec<(u16, metatron_wal::WalRecord)>,
    fired_timers: Vec<TimerEntry>,
    pub(crate) wal_buf: Vec<u8>,
}

pub(crate) struct CacheWrite<'a> {
    pub ns_id: NsId,
    pub key: &'a [u8],
    pub val: &'a [u8],
    pub kind: EntryKind,
    pub pinned: bool,
    pub expire_ms: u64,
    pub wal_op: Option<WalOp>,
}

impl CoreShard {
    pub fn new(
        core_id: usize,
        total_ram_bytes: u64,
        wal: Option<WalWriter>,
        pressure: Arc<MemoryPressureMonitor>,
        metrics: Arc<CoreMetricsShard>,
    ) -> Self {
        Self::new_with_clock(
            core_id,
            total_ram_bytes,
            CoreClock::new(),
            wal,
            pressure,
            metrics,
        )
    }

    pub fn new_with_clock(
        core_id: usize,
        total_ram_bytes: u64,
        clock: CoreClock,
        wal: Option<WalWriter>,
        pressure: Arc<MemoryPressureMonitor>,
        metrics: Arc<CoreMetricsShard>,
    ) -> Self {
        let queue_limit = total_ram_bytes / 10;
        let cache_limit = total_ram_bytes.saturating_sub(queue_limit);
        let start_ms = clock.now_ms();
        Self {
            core_id,
            clock,
            cache_arena: SlabArena::new(cache_limit),
            queue_arena: SlabArena::new(queue_limit),
            table: ShardTable::new(),
            wheel: HierarchicalTimingWheel::new(start_ms),
            wal,
            pressure,
            metrics,
            namespaces: HashMap::with_hasher(RandomState::new()),
            queues: HashMap::with_hasher(RandomState::new()),
            queue_ids: HashMap::with_hasher(RandomState::new()),
            job_queues: HashMap::with_hasher(RandomState::new()),
            next_queue_id: 1,
            next_job_seq: 1,
            fencing_epoch: 0,
            next_fencing_token: 1,
            capture_wal: false,
            wal_defer_commit: false,
            wal_partition: 0,
            next_repl_lsn: 1,
            captured_wal: Vec::new(),
            fired_timers: Vec::with_capacity(64),
            wal_buf: Vec::with_capacity(512),
        }
    }

    #[inline]
    pub fn set_fencing_epoch(&mut self, epoch: u64) {
        if epoch > self.fencing_epoch {
            self.fencing_epoch = epoch;
            self.next_fencing_token = 1;
        }
    }

    #[inline]
    pub fn fencing_epoch(&self) -> u64 {
        self.fencing_epoch
    }

    #[inline]
    pub fn set_wal_capture(&mut self, enabled: bool) {
        self.capture_wal = enabled;
        if !enabled {
            self.captured_wal.clear();
        }
    }

    #[inline]
    pub fn set_wal_defer_commit(&mut self, defer: bool) {
        self.wal_defer_commit = defer;
    }

    #[inline]
    pub fn set_wal_partition(&mut self, partition_id: u16) {
        self.wal_partition = partition_id;
    }

    #[inline]
    pub fn wal_has_uncommitted(&self) -> bool {
        self.wal.as_ref().is_some_and(|w| w.staging_used() > 0)
    }

    #[inline]
    pub fn wal_staging_used(&self) -> usize {
        self.wal.as_ref().map_or(0, WalWriter::staging_used)
    }

    #[inline]
    pub fn has_captured_wal(&self) -> bool {
        !self.captured_wal.is_empty()
    }

    #[inline]
    pub fn drain_captured_wal(&mut self) -> Vec<metatron_wal::WalRecord> {
        self.captured_wal.drain(..).map(|(_, r)| r).collect()
    }

    #[inline]
    pub fn drain_captured_wal_partitioned(&mut self) -> Vec<(u16, metatron_wal::WalRecord)> {
        std::mem::take(&mut self.captured_wal)
    }

    #[inline]
    pub fn core_id(&self) -> usize {
        self.core_id
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    #[inline]
    pub fn advance_manual_clock(&mut self, delta_ms: u64) -> u64 {
        self.clock.advance_manual(delta_ms)
    }

    #[inline]
    pub fn pressure(&self) -> &Arc<MemoryPressureMonitor> {
        &self.pressure
    }

    #[inline]
    pub fn metrics(&self) -> &Arc<CoreMetricsShard> {
        &self.metrics
    }

    #[inline]
    pub fn cache_used_bytes(&self) -> u64 {
        self.cache_arena.total_used_bytes()
    }

    #[inline]
    pub fn cache_limit_bytes(&self) -> u64 {
        self.cache_arena.hard_limit_bytes()
    }

    #[inline]
    pub fn queue_used_bytes(&self) -> u64 {
        self.queue_arena.total_used_bytes()
    }

    #[inline]
    pub fn queue_limit_bytes(&self) -> u64 {
        self.queue_arena.hard_limit_bytes()
    }

    #[inline]
    pub fn wal_last_lsn(&self) -> u64 {
        self.wal.as_ref().map_or(0, WalWriter::last_lsn)
    }

    pub fn wal_flush(&mut self) -> Result<u64> {
        match self.wal.as_mut() {
            Some(wal) => {
                let had_staged = wal.staging_used() > 0;
                let lsn = wal.commit()?;
                if had_staged {
                    self.metrics.uring_commits.fetch_add(1, Ordering::Relaxed);
                }
                Ok(lsn)
            }
            None => Ok(0),
        }
    }

    pub fn get_namespace(&self, ns_id: NsId) -> Option<&NamespaceSpec> {
        self.namespaces.get(&ns_id)
    }

    pub fn list_namespaces(&self) -> Vec<NamespaceSpec> {
        let mut list: Vec<NamespaceSpec> = self.namespaces.values().cloned().collect();
        list.sort_by_key(|spec| spec.ns_id);
        list
    }

    pub fn register_namespace(&mut self, spec: NamespaceSpec) -> Result<()> {
        spec.validate()?;
        if self.namespaces.contains_key(&spec.ns_id) {
            return Err(MetatronError::NamespaceExists(spec.ns_id.0));
        }
        if spec.mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_ns_register(&mut self.wal_buf, &spec);
            self.commit_wal_buf_noop(spec.ns_id, WalOp::NsSpec)?;
        }
        self.namespaces.insert(spec.ns_id, spec);
        Ok(())
    }

    pub fn drop_namespace(&mut self, ns_id: NsId) -> Result<()> {
        let Some(spec) = self.namespaces.get(&ns_id).cloned() else {
            return Err(MetatronError::NamespaceNotFound(ns_id.0));
        };
        if spec.mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_ns_drop(&mut self.wal_buf);
            self.commit_wal_buf_noop(ns_id, WalOp::NsSpec)?;
        }
        self.drop_namespace_local(ns_id);
        Ok(())
    }

    pub(crate) fn drop_namespace_local(&mut self, ns_id: NsId) {
        self.namespaces.remove(&ns_id);

        let handles: Vec<SlabHandle> = self
            .table
            .iter_live_slots(0)
            .filter(|slot| slot.ns_id == ns_id.0)
            .map(|slot| SlabHandle(slot.slab_handle))
            .collect();
        for handle in handles {
            if self
                .table
                .remove_if_handle(&self.cache_arena, ns_id, handle)
                .is_none()
            {
                let _ = self.table.remove_by_handle(ns_id, handle);
            }
            self.cache_arena.free(ns_id, handle);
        }

        let qkeys: Vec<(NsId, QueueId)> = self
            .queues
            .keys()
            .copied()
            .filter(|(nid, _)| *nid == ns_id)
            .collect();
        for key in qkeys {
            if let Some(q) = self.queues.remove(&key) {
                for (job_id, handle) in q.drain_all_handles() {
                    self.job_queues.remove(&job_id);
                    self.queue_arena.free(ns_id, handle);
                }
            }
        }
        self.queue_ids.retain(|(nid, _), _| *nid != ns_id);
    }

    pub fn namespace_stats(&self, ns_id: NsId) -> Result<NsRuntimeStats> {
        let spec = self
            .namespaces
            .get(&ns_id)
            .ok_or(MetatronError::NamespaceNotFound(ns_id.0))?;
        let now_ms = self.clock.now_ms();
        let key_count = self
            .table
            .iter_live_slots(now_ms)
            .filter(|slot| slot.ns_id == ns_id.0)
            .count();

        let mut queue_count = 0usize;
        let mut ready_jobs = 0usize;
        let mut inflight_jobs = 0usize;
        let mut delayed_jobs = 0usize;
        let mut dlq_jobs = 0usize;
        for ((nid, _), q) in &self.queues {
            if *nid == ns_id {
                queue_count += 1;
                ready_jobs += q.ready_len();
                inflight_jobs += q.inflight_len();
                delayed_jobs += q.delayed_len();
                dlq_jobs += q.dlq_len();
            }
        }

        Ok(NsRuntimeStats {
            ns_id: spec.ns_id,
            name: spec.name.clone(),
            mode: spec.mode,
            ram_limit_bytes: spec.ram_limit_bytes,
            default_ttl_ms: spec.default_ttl_ms,
            cache_used_bytes: self.cache_arena.ns_used_bytes(ns_id),
            queue_used_bytes: self.queue_arena.ns_used_bytes(ns_id),
            key_count,
            queue_count,
            ready_jobs,
            inflight_jobs,
            delayed_jobs,
            dlq_jobs,
        })
    }

    pub fn tick(&mut self) -> TickSummary {
        let now_ms = self.clock.refresh_ms();
        let mut fired_buf = mem::take(&mut self.fired_timers);
        fired_buf.clear();

        let timers_fired = self.wheel.advance(now_ms, &mut |entry| {
            fired_buf.push(entry);
        });

        let mut summary = TickSummary {
            now_ms,
            timers_fired,
            ..TickSummary::default()
        };

        for entry in fired_buf.drain(..) {
            match entry.kind {
                TimerKind::KvExpire => {
                    if self.expire_kv_timer(entry.ns_id, SlabHandle(entry.target_id), now_ms) {
                        summary.kv_expired += 1;
                    }
                }
                TimerKind::QueueDelay => {
                    let job_id = JobId(entry.target_id);
                    let queue_id = QueueId(entry.aux as u32);
                    if self.promote_delayed_job(entry.ns_id, queue_id, job_id, now_ms) {
                        summary.queue_delayed_ready += 1;
                    }
                }
                TimerKind::QueueLease => {
                    let job_id = JobId(entry.target_id);
                    let fencing_token = entry.aux;
                    match self.expire_queue_lease(entry.ns_id, job_id, fencing_token, now_ms) {
                        LeaseTimeoutOutcome::Retried => summary.queue_leases_retried += 1,
                        LeaseTimeoutOutcome::Dlq => summary.queue_leases_dlq += 1,
                        LeaseTimeoutOutcome::Ignored => {}
                    }
                }
            }
        }

        self.fired_timers = fired_buf;

        let reclaimed_cache = self.cache_arena.reclaim_empty_pages();
        let reclaimed_queue = self.queue_arena.reclaim_empty_pages();
        let reclaimed = reclaimed_cache + reclaimed_queue;
        if reclaimed > 0 {
            self.metrics
                .madvise_reclaimed_pages
                .fetch_add(reclaimed as u64, Ordering::Relaxed);
        }
        summary.reclaimed_pages = reclaimed;
        summary
    }

    fn expire_kv_timer(&mut self, ns_id: NsId, handle: SlabHandle, now_ms: u64) -> bool {
        let Some(key_ref) = self.cache_arena.get_key(handle) else {
            return false;
        };
        let slot = self.table.get(&self.cache_arena, ns_id, key_ref, 0);
        let Some(slot) = slot else {
            return false;
        };
        if slot.slab_handle != handle.0 || slot.expire_ms == 0 || slot.expire_ms > now_ms {
            return false;
        }
        if self
            .table
            .remove_if_handle(&self.cache_arena, ns_id, handle)
            .is_some()
        {
            self.cache_arena.free(ns_id, handle);
            return true;
        }
        false
    }

    #[inline]
    pub(crate) fn ns_spec(&self, ns_id: NsId) -> Result<(NamespaceMode, u64, u64)> {
        let spec = self
            .namespaces
            .get(&ns_id)
            .ok_or(MetatronError::NamespaceNotFound(ns_id.0))?;
        Ok((spec.mode, spec.ram_limit_bytes, spec.default_ttl_ms))
    }

    pub(crate) fn lookup_live_slot(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        now_ms: u64,
    ) -> Option<TableSlot> {
        // QUIRK: Pass now_ms=0 to ShardTable::get so expired slots are not deleted from the
        // table before we reclaim their SlabHandle from cache_arena.
        let slot = self.table.get(&self.cache_arena, ns_id, key, 0)?;
        if slot.expire_ms != 0 && now_ms >= slot.expire_ms {
            let handle = SlabHandle(slot.slab_handle);
            let _ = self.table.remove(&self.cache_arena, ns_id, key);
            self.cache_arena.free(ns_id, handle);
            return None;
        }
        Some(slot)
    }

    #[inline]
    pub(crate) fn alloc_fencing_token(&mut self) -> u64 {
        let seq = self.next_fencing_token;
        self.next_fencing_token = self.next_fencing_token.saturating_add(1).max(1);
        if self.fencing_epoch > 0 {
            encode_fencing_token(self.fencing_epoch, seq)
        } else {
            seq
        }
    }

    #[inline]
    pub(crate) fn alloc_job_id(&mut self) -> JobId {
        let seq = self.next_job_seq;
        self.next_job_seq = self.next_job_seq.saturating_add(1).max(1);
        let id = (((self.core_id as u64) & 0xFFFF) << 48) | (seq & 0x0000_FFFF_FFFF_FFFF);
        JobId(if id == 0 { 1 } else { id })
    }

    pub(crate) fn ensure_queue(&mut self, ns_id: NsId, name: &str) -> QueueId {
        if let Some(&qid) = self.queue_ids.get(&(ns_id, name.to_string())) {
            return qid;
        }
        let qid = QueueId(self.next_queue_id);
        self.next_queue_id = self.next_queue_id.saturating_add(1).max(1);
        let owned = name.to_string();
        self.queue_ids.insert((ns_id, owned.clone()), qid);
        self.queues.insert((ns_id, qid), WorkQueue::new(qid, owned));
        qid
    }

    pub(crate) fn commit_wal_buf<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        op: WalOp,
        probe: &mut P,
    ) -> Result<()> {
        let lsn = if let Some(wal) = self.wal.as_mut() {
            if self.wal_defer_commit {
                wal.stage(ns_id, op, &self.wal_buf)?
            } else {
                let start = Instant::now();
                let lsn = wal.append_and_commit(ns_id, op, &self.wal_buf)?;
                probe.add_wal_commit_us(start.elapsed().as_micros() as u64);
                self.metrics.uring_commits.fetch_add(1, Ordering::Relaxed);
                lsn
            }
        } else {
            let lsn = self.next_repl_lsn;
            self.next_repl_lsn = self.next_repl_lsn.saturating_add(1);
            lsn
        };
        if self.capture_wal {
            self.captured_wal.push((
                self.wal_partition,
                metatron_wal::WalRecord {
                    lsn,
                    ns_id,
                    op,
                    payload: self.wal_buf.clone(),
                },
            ));
        }
        Ok(())
    }

    pub(crate) fn commit_wal_buf_noop(&mut self, ns_id: NsId, op: WalOp) -> Result<()> {
        let lsn = if let Some(wal) = self.wal.as_mut() {
            let lsn = wal.append_and_commit(ns_id, op, &self.wal_buf)?;
            self.metrics.uring_commits.fetch_add(1, Ordering::Relaxed);
            lsn
        } else {
            let lsn = self.next_repl_lsn;
            self.next_repl_lsn = self.next_repl_lsn.saturating_add(1);
            lsn
        };
        if self.capture_wal {
            self.captured_wal.push((
                self.wal_partition,
                metatron_wal::WalRecord {
                    lsn,
                    ns_id,
                    op,
                    payload: self.wal_buf.clone(),
                },
            ));
        }
        Ok(())
    }

    pub(crate) fn store_cache_entry<P: OpProbe>(
        &mut self,
        w: CacheWrite<'_>,
        probe: &mut P,
    ) -> Result<SlabHandle> {
        let (mode, ram_limit, _) = self.ns_spec(w.ns_id)?;
        let now_ms = self.clock.now_ms();
        let existing = self.lookup_live_slot(w.ns_id, w.key, now_ms);
        let charge = charge_bytes_for(w.key.len(), w.val.len())
            .ok_or_else(|| MetatronError::InvalidArgument("entry exceeds max slab size".into()))?;

        let mut freed_existing = false;
        let handle = match self.cache_arena.alloc(w.ns_id, ram_limit, w.key, w.val) {
            Ok(h) => h,
            Err(MetatronError::QuotaExceeded(msg)) => {
                if let Some(old_slot) = existing {
                    let old_handle = SlabHandle(old_slot.slab_handle);
                    let old_charge = estimate_handle_charge(
                        &self.cache_arena,
                        old_handle,
                        old_slot.key_len as usize,
                    );
                    let new_ns_used = self
                        .cache_arena
                        .ns_used_bytes(w.ns_id)
                        .saturating_sub(old_charge)
                        .saturating_add(charge);
                    let new_total_used = self
                        .cache_arena
                        .total_used_bytes()
                        .saturating_sub(old_charge)
                        .saturating_add(charge);
                    if new_ns_used <= ram_limit
                        && new_total_used <= self.cache_arena.hard_limit_bytes()
                    {
                        if mode == NamespaceMode::Durable
                            && let Some(op) = w.wal_op
                        {
                            self.commit_wal_buf(w.ns_id, op, probe)?;
                        }
                        let _ = self.table.remove(&self.cache_arena, w.ns_id, w.key);
                        self.cache_arena.free(w.ns_id, old_handle);
                        freed_existing = true;
                        self.cache_arena.alloc(w.ns_id, ram_limit, w.key, w.val)?
                    } else {
                        self.metrics
                            .quota_exceeded_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(MetatronError::QuotaExceeded(msg));
                    }
                } else {
                    self.metrics
                        .quota_exceeded_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(MetatronError::QuotaExceeded(msg));
                }
            }
            Err(e) => return Err(e),
        };

        if !freed_existing
            && mode == NamespaceMode::Durable
            && let Some(op) = w.wal_op
            && let Err(e) = self.commit_wal_buf(w.ns_id, op, probe)
        {
            self.cache_arena.free(w.ns_id, handle);
            return Err(e);
        }

        let slot = TableSlot {
            ns_id: w.ns_id.0,
            tag_flags: pack_tag_flags(w.kind, w.pinned),
            key_len: w.key.len() as u16,
            slab_handle: handle.0,
            expire_ms: w.expire_ms,
        };
        if let Some(replaced) = self.table.insert_or_update(&self.cache_arena, slot, w.key) {
            self.cache_arena
                .free(w.ns_id, SlabHandle(replaced.slab_handle));
        }
        if w.expire_ms > 0 {
            self.wheel.schedule(TimerEntry {
                expire_ms: w.expire_ms,
                ns_id: w.ns_id,
                kind: TimerKind::KvExpire,
                target_id: handle.0,
                aux: 0,
            });
        }
        probe.add_simd_probe_steps(1);
        probe.add_slab_alloc_bytes(charge as u32);
        Ok(handle)
    }
}

pub(crate) enum LeaseTimeoutOutcome {
    Retried,
    Dlq,
    Ignored,
}
