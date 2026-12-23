use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::Ordering;

use metatron_core::{EntryKind, MetatronError, NamespaceMode, NsId, Result};
use metatron_mem::{SlabHandle, TimerEntry, TimerKind};
use metatron_observability::OpProbe;
use metatron_wal::WalOp;

use crate::kv::WriteOpts;
use crate::shard::{CacheWrite, CoreShard, is_slot_pinned, unpack_entry_kind};
use crate::snapshot::{
    encode_wal_hash_del, encode_wal_hash_set, encode_wal_lease_release, encode_wal_lease_set,
    encode_wal_rate_limit, encode_wal_zset_del, encode_wal_zset_set,
};

const RATE_LIMIT_SLOT_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitOutcome {
    pub allowed: bool,
    pub remaining: u64,
    pub retry_after_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseOutcome {
    pub acquired: bool,
    pub fencing_token: u64,
}

impl CoreShard {
    pub fn rate_limit<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        limit: u64,
        window_ms: u64,
        cost: u64,
        probe: &mut P,
    ) -> Result<RateLimitOutcome> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        if limit == 0 || window_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "limit and window_ms must be > 0".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let now_us = (now_ms as u128).saturating_mul(1_000);
        let window_us = (window_ms as u128).saturating_mul(1_000);
        let emission_us = (window_us / (limit as u128)).max(1);
        let burst_us = emission_us.saturating_mul(limit as u128);

        let existing = self.lookup_live_slot(ns_id, key, now_ms);
        let prev_tat_us = if let Some(slot) = existing {
            if unpack_entry_kind(slot.tag_flags)? != EntryKind::RateLimit {
                return Err(MetatronError::InvalidArgument(
                    "entry kind mismatch for rate_limit".into(),
                ));
            }
            let raw = self
                .cache_arena
                .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
                .map(|(_, v)| v)
                .unwrap_or(&[]);
            if raw.len() != RATE_LIMIT_SLOT_BYTES {
                return Err(MetatronError::CorruptData(
                    "invalid rate_limit slot size".into(),
                ));
            }
            u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8])) as u128
        } else {
            now_us
        };

        let base_tat = prev_tat_us.max(now_us);
        let increment = emission_us.saturating_mul(cost as u128);
        let new_tat = base_tat.saturating_add(increment);
        let allow_at = new_tat.saturating_sub(burst_us);

        if allow_at > now_us {
            probe.add_simd_probe_steps(1);
            let wait_us = allow_at - now_us;
            let retry_after_ms = wait_us.div_ceil(1_000) as u64;
            let current_used = base_tat.saturating_sub(now_us);
            let remaining = (burst_us.saturating_sub(current_used) / emission_us) as u64;
            return Ok(RateLimitOutcome {
                allowed: false,
                remaining,
                retry_after_ms,
            });
        }

        let used_after = new_tat.saturating_sub(now_us);
        let remaining = (burst_us.saturating_sub(used_after) / emission_us) as u64;

        let mut state_bytes = [0u8; RATE_LIMIT_SLOT_BYTES];
        state_bytes[0..8].copy_from_slice(&(new_tat as u64).to_le_bytes());
        state_bytes[8..16].copy_from_slice(&(emission_us as u64).to_le_bytes());

        let new_tat_ms = new_tat.div_ceil(1_000) as u64;
        let expire_ms = new_tat_ms.saturating_add(window_ms);

        if let Some(mut slot) = existing {
            if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_rate_limit(&mut self.wal_buf, expire_ms, key, &state_bytes);
                self.commit_wal_buf(ns_id, WalOp::RateLimit, probe)?;
            }
            let handle = SlabHandle(slot.slab_handle);
            if let Some(val_mut) = self.cache_arena.get_mut_val(handle, slot.key_len as usize)
                && val_mut.len() == RATE_LIMIT_SLOT_BYTES
            {
                val_mut.copy_from_slice(&state_bytes);
            }
            slot.expire_ms = expire_ms;
            let _ = self.table.insert_or_update(&self.cache_arena, slot, key);
            self.wheel.schedule(TimerEntry {
                expire_ms,
                ns_id,
                kind: TimerKind::KvExpire,
                target_id: handle.0,
                aux: 0,
            });
            probe.add_simd_probe_steps(1);
        } else {
            let wal_op = if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_rate_limit(&mut self.wal_buf, expire_ms, key, &state_bytes);
                Some(WalOp::RateLimit)
            } else {
                None
            };
            self.store_cache_entry(
                CacheWrite {
                    ns_id,
                    key,
                    val: &state_bytes,
                    kind: EntryKind::RateLimit,
                    pinned: true,
                    expire_ms,
                    wal_op,
                },
                probe,
            )?;
        }

        Ok(RateLimitOutcome {
            allowed: true,
            remaining,
            retry_after_ms: 0,
        })
    }

    pub fn lease_acquire<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        owner: &[u8],
        ttl_ms: u64,
        probe: &mut P,
    ) -> Result<LeaseOutcome> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if key.is_empty() || owner.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "lease key and owner must not be empty".into(),
            ));
        }
        if owner.len() > u16::MAX as usize {
            return Err(MetatronError::InvalidArgument(
                "lease owner exceeds u16::MAX".into(),
            ));
        }
        if ttl_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "lease ttl_ms must be > 0".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        if let Some(slot) = self.lookup_live_slot(ns_id, key, now_ms) {
            if unpack_entry_kind(slot.tag_flags)? != EntryKind::Lease {
                return Err(MetatronError::InvalidArgument(
                    "entry kind mismatch for lease".into(),
                ));
            }
            probe.add_simd_probe_steps(1);
            return Ok(LeaseOutcome {
                acquired: false,
                fencing_token: 0,
            });
        }

        let token = self.alloc_fencing_token();
        let expire_ms = now_ms.saturating_add(ttl_ms);
        let packed = encode_lease_val(token, owner);

        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_lease_set(&mut self.wal_buf, expire_ms, token, key, owner);
            Some(WalOp::Lease)
        } else {
            None
        };

        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: &packed,
                kind: EntryKind::Lease,
                pinned: true,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(LeaseOutcome {
            acquired: true,
            fencing_token: token,
        })
    }

    pub fn lease_renew<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        owner: &[u8],
        fencing_token: u64,
        ttl_ms: u64,
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if key.is_empty() || owner.is_empty() || ttl_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "invalid lease renew arguments".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        probe.add_simd_probe_steps(1);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let Some(mut slot) = self.lookup_live_slot(ns_id, key, now_ms) else {
            return Ok(false);
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Lease {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for lease".into(),
            ));
        }
        let raw = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
            .map(|(_, v)| v)
            .ok_or_else(|| MetatronError::CorruptData("missing lease slab payload".into()))?;
        let (cur_token, cur_owner) = decode_lease_val(raw)?;
        if cur_token != fencing_token {
            return Err(MetatronError::FencingMismatch {
                expected: cur_token,
                actual: fencing_token,
            });
        }
        if cur_owner != owner {
            return Err(MetatronError::PermissionDenied(
                "lease owned by different holder".into(),
            ));
        }

        let expire_ms = now_ms.saturating_add(ttl_ms);
        if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_lease_set(&mut self.wal_buf, expire_ms, fencing_token, key, owner);
            self.commit_wal_buf(ns_id, WalOp::Lease, probe)?;
        }

        slot.expire_ms = expire_ms;
        let _ = self.table.insert_or_update(&self.cache_arena, slot, key);
        self.wheel.schedule(TimerEntry {
            expire_ms,
            ns_id,
            kind: TimerKind::KvExpire,
            target_id: slot.slab_handle,
            aux: 0,
        });
        Ok(true)
    }

    pub fn lease_release<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        owner: &[u8],
        fencing_token: u64,
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if key.is_empty() || owner.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "lease key and owner must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        probe.add_simd_probe_steps(1);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let Some(slot) = self.lookup_live_slot(ns_id, key, now_ms) else {
            return Ok(false);
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Lease {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for lease".into(),
            ));
        }
        let raw = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
            .map(|(_, v)| v)
            .ok_or_else(|| MetatronError::CorruptData("missing lease slab payload".into()))?;
        let (cur_token, cur_owner) = decode_lease_val(raw)?;
        if cur_token != fencing_token {
            return Err(MetatronError::FencingMismatch {
                expected: cur_token,
                actual: fencing_token,
            });
        }
        if cur_owner != owner {
            return Err(MetatronError::PermissionDenied(
                "lease owned by different holder".into(),
            ));
        }

        if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_lease_release(&mut self.wal_buf, key);
            self.commit_wal_buf(ns_id, WalOp::Lease, probe)?;
        }
        let _ = self.table.remove(&self.cache_arena, ns_id, key);
        self.cache_arena.free(ns_id, SlabHandle(slot.slab_handle));
        Ok(true)
    }

    pub fn hget<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        field: &[u8],
        probe: &mut P,
    ) -> Result<Option<Vec<u8>>> {
        let _ = self.ns_spec(ns_id)?;
        if key.is_empty() || field.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "hash key and field must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        probe.add_simd_probe_steps(1);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let Some(slot) = self.lookup_live_slot(ns_id, key, now_ms) else {
            return Ok(None);
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Hash {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for hash".into(),
            ));
        }
        let Some((_, packed)) = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
        else {
            return Ok(None);
        };
        hash_find_field(packed, field)
    }

    pub fn hset<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        field: &[u8],
        val: &[u8],
        opts: WriteOpts,
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() || field.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "hash key and field must not be empty".into(),
            ));
        }
        if field.len() > u16::MAX as usize || val.len() > u32::MAX as usize {
            return Err(MetatronError::InvalidArgument(
                "hash field or value exceeds length limit".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let admitted = self.pressure.cache_admit();
        probe.set_cache_admit(admitted);
        if !opts.pinned && !admitted {
            self.metrics
                .cache_pressure_skips
                .fetch_add(1, Ordering::Relaxed);
            return Err(MetatronError::MemoryPressure(
                "cache admission paused under memory pressure".into(),
            ));
        }

        let now_ms = self.clock.now_ms();
        let (new_packed, inserted, existing_expire) = if let Some(slot) =
            self.lookup_live_slot(ns_id, key, now_ms)
        {
            if unpack_entry_kind(slot.tag_flags)? != EntryKind::Hash {
                return Err(MetatronError::InvalidArgument(
                    "entry kind mismatch for hash".into(),
                ));
            }
            let raw = self
                .cache_arena
                .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
                .map(|(_, v)| v)
                .ok_or_else(|| MetatronError::CorruptData("missing hash slab payload".into()))?;
            let (buf, is_new) = hash_upsert_packed(raw, field, val)?;
            (buf, is_new, Some(slot.expire_ms))
        } else {
            let mut buf = Vec::with_capacity(4 + 6 + field.len() + val.len());
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&(field.len() as u16).to_le_bytes());
            buf.extend_from_slice(&(val.len() as u32).to_le_bytes());
            buf.extend_from_slice(field);
            buf.extend_from_slice(val);
            (buf, true, None)
        };

        let expire_ms = resolve_write_expire(now_ms, opts, default_ttl_ms, existing_expire);
        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_hash_set(&mut self.wal_buf, opts.pinned, expire_ms, key, &new_packed);
            Some(WalOp::HashOp)
        } else {
            None
        };

        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: &new_packed,
                kind: EntryKind::Hash,
                pinned: opts.pinned,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(inserted)
    }

    pub fn hdel<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        field: &[u8],
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if key.is_empty() || field.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "hash key and field must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let Some(slot) = self.lookup_live_slot(ns_id, key, now_ms) else {
            probe.add_simd_probe_steps(1);
            return Ok(false);
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Hash {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for hash".into(),
            ));
        }
        let raw = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
            .map(|(_, v)| v)
            .ok_or_else(|| MetatronError::CorruptData("missing hash slab payload".into()))?;
        let Some((new_packed, remaining)) = hash_remove_packed(raw, field)? else {
            probe.add_simd_probe_steps(1);
            return Ok(false);
        };

        if remaining == 0 {
            if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_hash_del(&mut self.wal_buf, key);
                self.commit_wal_buf(ns_id, WalOp::HashOp, probe)?;
            }
            let _ = self.table.remove(&self.cache_arena, ns_id, key);
            self.cache_arena.free(ns_id, SlabHandle(slot.slab_handle));
            probe.add_simd_probe_steps(1);
            return Ok(true);
        }

        let pinned = is_slot_pinned(slot.tag_flags);
        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_hash_set(&mut self.wal_buf, pinned, slot.expire_ms, key, &new_packed);
            Some(WalOp::HashOp)
        } else {
            None
        };
        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: &new_packed,
                kind: EntryKind::Hash,
                pinned,
                expire_ms: slot.expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(true)
    }

    pub fn zadd<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        score: f64,
        member: &[u8],
        opts: WriteOpts,
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() || member.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "zset key and member must not be empty".into(),
            ));
        }
        if score.is_nan() {
            return Err(MetatronError::InvalidArgument(
                "zset score must not be NaN".into(),
            ));
        }
        if member.len() > u16::MAX as usize {
            return Err(MetatronError::InvalidArgument(
                "zset member exceeds u16::MAX".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let admitted = self.pressure.cache_admit();
        probe.set_cache_admit(admitted);
        if !opts.pinned && !admitted {
            self.metrics
                .cache_pressure_skips
                .fetch_add(1, Ordering::Relaxed);
            return Err(MetatronError::MemoryPressure(
                "cache admission paused under memory pressure".into(),
            ));
        }

        let norm_score = if score == 0.0 { 0.0 } else { score };
        let now_ms = self.clock.now_ms();
        let (new_packed, inserted, existing_expire) = if let Some(slot) =
            self.lookup_live_slot(ns_id, key, now_ms)
        {
            if unpack_entry_kind(slot.tag_flags)? != EntryKind::ZSet {
                return Err(MetatronError::InvalidArgument(
                    "entry kind mismatch for zset".into(),
                ));
            }
            let raw = self
                .cache_arena
                .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
                .map(|(_, v)| v)
                .ok_or_else(|| MetatronError::CorruptData("missing zset slab payload".into()))?;
            let (buf, is_new) = zset_upsert_packed(raw, norm_score, member)?;
            (buf, is_new, Some(slot.expire_ms))
        } else {
            let mut buf = Vec::with_capacity(4 + 10 + member.len());
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&norm_score.to_bits().to_le_bytes());
            buf.extend_from_slice(&(member.len() as u16).to_le_bytes());
            buf.extend_from_slice(member);
            (buf, true, None)
        };

        let expire_ms = resolve_write_expire(now_ms, opts, default_ttl_ms, existing_expire);
        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_zset_set(&mut self.wal_buf, opts.pinned, expire_ms, key, &new_packed);
            Some(WalOp::ZSetOp)
        } else {
            None
        };

        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: &new_packed,
                kind: EntryKind::ZSet,
                pinned: opts.pinned,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(inserted)
    }

    pub fn zrange<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        start: i64,
        stop: i64,
        probe: &mut P,
    ) -> Result<Vec<(Vec<u8>, f64)>> {
        let _ = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        probe.add_simd_probe_steps(1);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let Some(slot) = self.lookup_live_slot(ns_id, key, now_ms) else {
            return Ok(Vec::new());
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::ZSet {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for zset".into(),
            ));
        }
        let Some((_, packed)) = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
        else {
            return Ok(Vec::new());
        };
        zset_range_packed(packed, start, stop)
    }

    pub fn zrem<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        member: &[u8],
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
        if key.is_empty() || member.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "zset key and member must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let Some(slot) = self.lookup_live_slot(ns_id, key, now_ms) else {
            probe.add_simd_probe_steps(1);
            return Ok(false);
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::ZSet {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for zset".into(),
            ));
        }
        let raw = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
            .map(|(_, v)| v)
            .ok_or_else(|| MetatronError::CorruptData("missing zset slab payload".into()))?;
        let Some((new_packed, remaining)) = zset_remove_packed(raw, member)? else {
            probe.add_simd_probe_steps(1);
            return Ok(false);
        };

        if remaining == 0 {
            if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_zset_del(&mut self.wal_buf, key);
                self.commit_wal_buf(ns_id, WalOp::ZSetOp, probe)?;
            }
            let _ = self.table.remove(&self.cache_arena, ns_id, key);
            self.cache_arena.free(ns_id, SlabHandle(slot.slab_handle));
            probe.add_simd_probe_steps(1);
            return Ok(true);
        }

        let pinned = is_slot_pinned(slot.tag_flags);
        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_zset_set(&mut self.wal_buf, pinned, slot.expire_ms, key, &new_packed);
            Some(WalOp::ZSetOp)
        } else {
            None
        };
        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: &new_packed,
                kind: EntryKind::ZSet,
                pinned,
                expire_ms: slot.expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(true)
    }
}

#[inline]
fn resolve_write_expire(
    now_ms: u64,
    opts: WriteOpts,
    default_ttl_ms: u64,
    existing_expire: Option<u64>,
) -> u64 {
    if opts.ttl_ms > 0 {
        now_ms.saturating_add(opts.ttl_ms)
    } else if let Some(prev) = existing_expire {
        if !opts.pinned && prev == 0 {
            now_ms.saturating_add(default_ttl_ms)
        } else {
            prev
        }
    } else if !opts.pinned {
        now_ms.saturating_add(default_ttl_ms)
    } else {
        0
    }
}

pub(crate) fn encode_lease_val(token: u64, owner: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + owner.len());
    out.extend_from_slice(&token.to_le_bytes());
    out.extend_from_slice(&(owner.len() as u16).to_le_bytes());
    out.extend_from_slice(owner);
    out
}

pub(crate) fn decode_lease_val(raw: &[u8]) -> Result<(u64, &[u8])> {
    if raw.len() < 10 {
        return Err(MetatronError::CorruptData("truncated lease payload".into()));
    }
    let token = u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
    let owner_len = u16::from_le_bytes([raw[8], raw[9]]) as usize;
    if raw.len() < 10 + owner_len {
        return Err(MetatronError::CorruptData("truncated lease owner".into()));
    }
    Ok((token, &raw[10..10 + owner_len]))
}

fn hash_find_field(packed: &[u8], target: &[u8]) -> Result<Option<Vec<u8>>> {
    if packed.len() < 4 {
        return Err(MetatronError::CorruptData("truncated hash header".into()));
    }
    let count = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    let mut pos = 4usize;
    for _ in 0..count {
        if pos + 6 > packed.len() {
            return Err(MetatronError::CorruptData("truncated hash entry".into()));
        }
        let flen = u16::from_le_bytes([packed[pos], packed[pos + 1]]) as usize;
        let vlen = u32::from_le_bytes([
            packed[pos + 2],
            packed[pos + 3],
            packed[pos + 4],
            packed[pos + 5],
        ]) as usize;
        pos += 6;
        let end = pos
            .checked_add(flen)
            .and_then(|v| v.checked_add(vlen))
            .ok_or_else(|| MetatronError::CorruptData("hash entry length overflow".into()))?;
        if end > packed.len() {
            return Err(MetatronError::CorruptData("truncated hash payload".into()));
        }
        let field = &packed[pos..pos + flen];
        let val = &packed[pos + flen..end];
        if field == target {
            return Ok(Some(val.to_vec()));
        }
        pos = end;
    }
    Ok(None)
}

fn hash_upsert_packed(packed: &[u8], field: &[u8], val: &[u8]) -> Result<(Vec<u8>, bool)> {
    if packed.len() < 4 {
        return Err(MetatronError::CorruptData("truncated hash header".into()));
    }
    let count = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    let mut out = Vec::with_capacity(packed.len() + 6 + field.len() + val.len());
    out.extend_from_slice(&0u32.to_le_bytes());

    let mut pos = 4usize;
    let mut replaced = false;
    let mut new_count = 0u32;

    for _ in 0..count {
        if pos + 6 > packed.len() {
            return Err(MetatronError::CorruptData("truncated hash entry".into()));
        }
        let flen = u16::from_le_bytes([packed[pos], packed[pos + 1]]) as usize;
        let vlen = u32::from_le_bytes([
            packed[pos + 2],
            packed[pos + 3],
            packed[pos + 4],
            packed[pos + 5],
        ]) as usize;
        pos += 6;
        let end = pos
            .checked_add(flen)
            .and_then(|v| v.checked_add(vlen))
            .ok_or_else(|| MetatronError::CorruptData("hash entry length overflow".into()))?;
        if end > packed.len() {
            return Err(MetatronError::CorruptData("truncated hash payload".into()));
        }
        let cur_field = &packed[pos..pos + flen];
        let cur_val = &packed[pos + flen..end];
        if cur_field == field {
            out.extend_from_slice(&(field.len() as u16).to_le_bytes());
            out.extend_from_slice(&(val.len() as u32).to_le_bytes());
            out.extend_from_slice(field);
            out.extend_from_slice(val);
            replaced = true;
        } else {
            out.extend_from_slice(&(flen as u16).to_le_bytes());
            out.extend_from_slice(&(vlen as u32).to_le_bytes());
            out.extend_from_slice(cur_field);
            out.extend_from_slice(cur_val);
        }
        new_count += 1;
        pos = end;
    }

    if !replaced {
        out.extend_from_slice(&(field.len() as u16).to_le_bytes());
        out.extend_from_slice(&(val.len() as u32).to_le_bytes());
        out.extend_from_slice(field);
        out.extend_from_slice(val);
        new_count += 1;
    }
    out[0..4].copy_from_slice(&new_count.to_le_bytes());
    Ok((out, !replaced))
}

fn hash_remove_packed(packed: &[u8], target: &[u8]) -> Result<Option<(Vec<u8>, u32)>> {
    if packed.len() < 4 {
        return Err(MetatronError::CorruptData("truncated hash header".into()));
    }
    let count = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    let mut out = Vec::with_capacity(packed.len());
    out.extend_from_slice(&0u32.to_le_bytes());

    let mut pos = 4usize;
    let mut found = false;
    let mut new_count = 0u32;

    for _ in 0..count {
        if pos + 6 > packed.len() {
            return Err(MetatronError::CorruptData("truncated hash entry".into()));
        }
        let flen = u16::from_le_bytes([packed[pos], packed[pos + 1]]) as usize;
        let vlen = u32::from_le_bytes([
            packed[pos + 2],
            packed[pos + 3],
            packed[pos + 4],
            packed[pos + 5],
        ]) as usize;
        pos += 6;
        let end = pos
            .checked_add(flen)
            .and_then(|v| v.checked_add(vlen))
            .ok_or_else(|| MetatronError::CorruptData("hash entry length overflow".into()))?;
        if end > packed.len() {
            return Err(MetatronError::CorruptData("truncated hash payload".into()));
        }
        let cur_field = &packed[pos..pos + flen];
        let cur_val = &packed[pos + flen..end];
        if cur_field == target {
            found = true;
        } else {
            out.extend_from_slice(&(flen as u16).to_le_bytes());
            out.extend_from_slice(&(vlen as u32).to_le_bytes());
            out.extend_from_slice(cur_field);
            out.extend_from_slice(cur_val);
            new_count += 1;
        }
        pos = end;
    }

    if !found {
        return Ok(None);
    }
    out[0..4].copy_from_slice(&new_count.to_le_bytes());
    Ok(Some((out, new_count)))
}

#[inline]
fn cmp_zset_entry(score_a: f64, member_a: &[u8], score_b: f64, member_b: &[u8]) -> CmpOrdering {
    score_a
        .total_cmp(&score_b)
        .then_with(|| member_a.cmp(member_b))
}

fn zset_parse_entries(packed: &[u8]) -> Result<Vec<(f64, &[u8])>> {
    if packed.len() < 4 {
        return Err(MetatronError::CorruptData("truncated zset header".into()));
    }
    let count = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    let mut entries = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        if pos + 10 > packed.len() {
            return Err(MetatronError::CorruptData("truncated zset entry".into()));
        }
        let score = f64::from_bits(u64::from_le_bytes(
            packed[pos..pos + 8].try_into().unwrap_or([0; 8]),
        ));
        let mlen = u16::from_le_bytes([packed[pos + 8], packed[pos + 9]]) as usize;
        pos += 10;
        let end = pos
            .checked_add(mlen)
            .ok_or_else(|| MetatronError::CorruptData("zset member length overflow".into()))?;
        if end > packed.len() {
            return Err(MetatronError::CorruptData("truncated zset member".into()));
        }
        entries.push((score, &packed[pos..end]));
        pos = end;
    }
    Ok(entries)
}

fn zset_encode_entries(entries: &[(f64, &[u8])]) -> Vec<u8> {
    let total_bytes: usize = 4 + entries.iter().map(|(_, m)| 10 + m.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for &(score, member) in entries {
        out.extend_from_slice(&score.to_bits().to_le_bytes());
        out.extend_from_slice(&(member.len() as u16).to_le_bytes());
        out.extend_from_slice(member);
    }
    out
}

fn zset_upsert_packed(packed: &[u8], score: f64, member: &[u8]) -> Result<(Vec<u8>, bool)> {
    let mut entries = zset_parse_entries(packed)?;
    let mut is_new = true;
    if let Some(idx) = entries.iter().position(|&(_, m)| m == member) {
        entries.remove(idx);
        is_new = false;
    }
    let insert_pos = entries
        .binary_search_by(|&(s, m)| cmp_zset_entry(s, m, score, member))
        .unwrap_or_else(|pos| pos);
    entries.insert(insert_pos, (score, member));
    Ok((zset_encode_entries(&entries), is_new))
}

fn zset_range_packed(packed: &[u8], start: i64, stop: i64) -> Result<Vec<(Vec<u8>, f64)>> {
    let entries = zset_parse_entries(packed)?;
    let len = entries.len() as i64;
    if len == 0 {
        return Ok(Vec::new());
    }
    let s = if start < 0 {
        (len + start).max(0)
    } else {
        start
    };
    let e = if stop < 0 {
        len + stop
    } else {
        stop.min(len - 1)
    };
    if s >= len || e < 0 || s > e {
        return Ok(Vec::new());
    }
    let start_idx = s as usize;
    let end_idx = e as usize;
    let mut out = Vec::with_capacity(end_idx - start_idx + 1);
    for &(score, member) in &entries[start_idx..=end_idx] {
        out.push((member.to_vec(), score));
    }
    Ok(out)
}

fn zset_remove_packed(packed: &[u8], target: &[u8]) -> Result<Option<(Vec<u8>, u32)>> {
    let mut entries = zset_parse_entries(packed)?;
    let Some(idx) = entries.iter().position(|&(_, m)| m == target) else {
        return Ok(None);
    };
    entries.remove(idx);
    let remaining = entries.len() as u32;
    Ok(Some((zset_encode_entries(&entries), remaining)))
}
