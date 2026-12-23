use std::sync::atomic::Ordering;

use metatron_core::{EntryKind, MetatronError, NamespaceMode, NsId, Result};
use metatron_mem::{SlabHandle, TimerEntry, TimerKind};
use metatron_observability::OpProbe;
use metatron_wal::WalOp;

use crate::shard::{CacheWrite, CoreShard, is_slot_pinned, unpack_entry_kind};
use crate::snapshot::{
    encode_wal_bitmap_set, encode_wal_hash_set, encode_wal_kv_del, encode_wal_kv_set,
    encode_wal_zset_set,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteOpts {
    pub ttl_ms: u64,
    pub pinned: bool,
}

impl CoreShard {
    pub fn get<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        probe: &mut P,
    ) -> Result<Option<Vec<u8>>> {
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
            return Ok(None);
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Kv {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for kv get".into(),
            ));
        }
        let Some((_, val)) = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
        else {
            return Ok(None);
        };
        Ok(Some(val.to_vec()))
    }

    pub fn set<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        val: &[u8],
        ttl_ms: u64,
        pinned: bool,
        probe: &mut P,
    ) -> Result<()> {
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let admitted = self.pressure.cache_admit();
        probe.set_cache_admit(admitted);
        if !pinned && !admitted {
            self.metrics
                .cache_pressure_skips
                .fetch_add(1, Ordering::Relaxed);
            return Err(MetatronError::MemoryPressure(
                "cache admission paused under memory pressure".into(),
            ));
        }

        let now_ms = self.clock.now_ms();
        let effective_ttl = if !pinned && ttl_ms == 0 {
            default_ttl_ms
        } else {
            ttl_ms
        };
        let expire_ms = if effective_ttl > 0 {
            now_ms.saturating_add(effective_ttl)
        } else {
            0
        };

        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_kv_set(&mut self.wal_buf, pinned, expire_ms, key, val);
            Some(WalOp::KvSet)
        } else {
            None
        };

        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val,
                kind: EntryKind::Kv,
                pinned,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(())
    }

    pub fn del<P: OpProbe>(&mut self, ns_id: NsId, key: &[u8], probe: &mut P) -> Result<bool> {
        let (mode, _, _) = self.ns_spec(ns_id)?;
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
            return Ok(false);
        };
        if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_kv_del(&mut self.wal_buf, key);
            self.commit_wal_buf(ns_id, WalOp::KvDel, probe)?;
        }
        let _ = self.table.remove(&self.cache_arena, ns_id, key);
        self.cache_arena.free(ns_id, SlabHandle(slot.slab_handle));
        Ok(true)
    }

    pub fn cas<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        expected: Option<&[u8]>,
        new_val: &[u8],
        opts: WriteOpts,
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let live = self.lookup_live_slot(ns_id, key, now_ms);
        let matched = match (expected, live) {
            (None, None) => true,
            (None, Some(_)) => false,
            (Some(_), None) => false,
            (Some(exp), Some(slot)) => {
                if unpack_entry_kind(slot.tag_flags)? != EntryKind::Kv {
                    return Err(MetatronError::InvalidArgument(
                        "entry kind mismatch for kv cas".into(),
                    ));
                }
                self.cache_arena
                    .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
                    .is_some_and(|(_, cur)| cur == exp)
            }
        };
        if !matched {
            probe.add_simd_probe_steps(1);
            return Ok(false);
        }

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

        let effective_ttl = if !opts.pinned && opts.ttl_ms == 0 {
            default_ttl_ms
        } else {
            opts.ttl_ms
        };
        let expire_ms = if effective_ttl > 0 {
            now_ms.saturating_add(effective_ttl)
        } else {
            0
        };

        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_kv_set(&mut self.wal_buf, opts.pinned, expire_ms, key, new_val);
            Some(WalOp::KvSet)
        } else {
            None
        };

        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: new_val,
                kind: EntryKind::Kv,
                pinned: opts.pinned,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(true)
    }

    pub fn incr<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        delta: i64,
        ttl_ms: u64,
        pinned: bool,
        probe: &mut P,
    ) -> Result<i64> {
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let admitted = self.pressure.cache_admit();
        probe.set_cache_admit(admitted);
        if !pinned && !admitted {
            self.metrics
                .cache_pressure_skips
                .fetch_add(1, Ordering::Relaxed);
            return Err(MetatronError::MemoryPressure(
                "cache admission paused under memory pressure".into(),
            ));
        }

        let now_ms = self.clock.now_ms();
        let (current, existing_expire) =
            if let Some(slot) = self.lookup_live_slot(ns_id, key, now_ms) {
                if unpack_entry_kind(slot.tag_flags)? != EntryKind::Kv {
                    return Err(MetatronError::InvalidArgument(
                        "entry kind mismatch for kv incr".into(),
                    ));
                }
                let val_bytes = self
                    .cache_arena
                    .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
                    .map(|(_, v)| v)
                    .unwrap_or(&[]);
                let parsed = std::str::from_utf8(val_bytes)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                    .ok_or_else(|| {
                        MetatronError::InvalidArgument("value is not a valid i64 integer".into())
                    })?;
                (parsed, Some(slot.expire_ms))
            } else {
                (0i64, None)
            };

        let next = current
            .checked_add(delta)
            .ok_or_else(|| MetatronError::InvalidArgument("integer overflow".into()))?;
        let next_str = next.to_string();

        let expire_ms = if ttl_ms > 0 {
            now_ms.saturating_add(ttl_ms)
        } else if let Some(prev_exp) = existing_expire {
            if !pinned && prev_exp == 0 {
                now_ms.saturating_add(default_ttl_ms)
            } else {
                prev_exp
            }
        } else if !pinned {
            now_ms.saturating_add(default_ttl_ms)
        } else {
            0
        };

        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_kv_set(
                &mut self.wal_buf,
                pinned,
                expire_ms,
                key,
                next_str.as_bytes(),
            );
            Some(WalOp::KvSet)
        } else {
            None
        };

        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: next_str.as_bytes(),
                kind: EntryKind::Kv,
                pinned,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(next)
    }

    pub fn ttl_ms<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        probe: &mut P,
    ) -> Result<Option<u64>> {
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
            return Ok(None);
        };
        if slot.expire_ms == 0 {
            Ok(Some(0))
        } else {
            Ok(Some(slot.expire_ms.saturating_sub(now_ms)))
        }
    }

    pub fn touch<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        ttl_ms: u64,
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        probe.set_owner_core(self.core_id as u16);
        probe.add_simd_probe_steps(1);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let Some(mut slot) = self.lookup_live_slot(ns_id, key, now_ms) else {
            return Ok(false);
        };
        let pinned = is_slot_pinned(slot.tag_flags);
        let new_expire_ms = if ttl_ms > 0 {
            now_ms.saturating_add(ttl_ms)
        } else if !pinned {
            now_ms.saturating_add(default_ttl_ms)
        } else {
            0
        };

        if mode == NamespaceMode::Durable {
            let kind = unpack_entry_kind(slot.tag_flags)?;
            let val_copy = self
                .cache_arena
                .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
                .map(|(_, v)| v.to_vec())
                .unwrap_or_default();
            match kind {
                EntryKind::Kv => {
                    self.wal_buf.clear();
                    encode_wal_kv_set(&mut self.wal_buf, pinned, new_expire_ms, key, &val_copy);
                    self.commit_wal_buf(ns_id, WalOp::KvSet, probe)?;
                }
                EntryKind::Hash => {
                    self.wal_buf.clear();
                    encode_wal_hash_set(&mut self.wal_buf, pinned, new_expire_ms, key, &val_copy);
                    self.commit_wal_buf(ns_id, WalOp::HashOp, probe)?;
                }
                EntryKind::ZSet => {
                    self.wal_buf.clear();
                    encode_wal_zset_set(&mut self.wal_buf, pinned, new_expire_ms, key, &val_copy);
                    self.commit_wal_buf(ns_id, WalOp::ZSetOp, probe)?;
                }
                EntryKind::Bitmap => {
                    self.wal_buf.clear();
                    encode_wal_bitmap_set(&mut self.wal_buf, pinned, new_expire_ms, key, &val_copy);
                    self.commit_wal_buf(ns_id, WalOp::BitmapOp, probe)?;
                }
                EntryKind::RateLimit | EntryKind::Lease => {}
            }
        }

        slot.expire_ms = new_expire_ms;
        let _ = self.table.insert_or_update(&self.cache_arena, slot, key);
        if new_expire_ms > 0 {
            self.wheel.schedule(TimerEntry {
                expire_ms: new_expire_ms,
                ns_id,
                kind: TimerKind::KvExpire,
                target_id: slot.slab_handle,
                aux: 0,
            });
        }
        Ok(true)
    }
}
