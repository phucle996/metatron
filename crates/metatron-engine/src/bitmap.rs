use std::sync::atomic::Ordering;

use metatron_core::{BitOpKind, EntryKind, MetatronError, NamespaceMode, NsId, Result};
use metatron_mem::{SlabHandle, TimerEntry, TimerKind};
use metatron_observability::OpProbe;
use metatron_wal::WalOp;

use crate::kv::WriteOpts;
use crate::shard::{CacheWrite, CoreShard, is_slot_pinned, unpack_entry_kind};
use crate::snapshot::encode_wal_bitmap_set;

pub const MAX_BITMAP_BYTES: usize = 4_000_000;
pub const MAX_BITMAP_BITS: u64 = (MAX_BITMAP_BYTES as u64) * 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitMaskParams<'a> {
    pub byte_offset: u32,
    pub op: BitOpKind,
    pub mask: &'a [u8],
    pub opts: WriteOpts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitMaskOutcome {
    pub previous: Vec<u8>,
    pub current: Vec<u8>,
    pub popcount: u64,
}

#[inline]
pub fn popcount_bytes(bytes: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        if bytes.len() >= 64
            && std::arch::is_x86_feature_detected!("avx512vpopcntdq")
            && std::arch::is_x86_feature_detected!("avx512vl")
        {
            // SAFETY: AVX-512 VPOPCNTDQ + VL verified by runtime feature detection.
            return unsafe { popcount_bytes_avx512(bytes) };
        }
        if std::arch::is_x86_feature_detected!("popcnt") {
            // SAFETY: POPCNT verified by runtime feature detection.
            return unsafe { popcount_bytes_popcnt(bytes) };
        }
    }
    popcount_bytes_sw(bytes)
}

#[inline]
fn popcount_bytes_sw(bytes: &[u8]) -> u64 {
    let mut total = 0u64;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        total += u64::from_ne_bytes(*chunk).count_ones() as u64;
    }
    for &b in rem {
        total += b.count_ones() as u64;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "popcnt")]
unsafe fn popcount_bytes_popcnt(bytes: &[u8]) -> u64 {
    let mut s0 = 0u64;
    let mut s1 = 0u64;
    let mut s2 = 0u64;
    let mut s3 = 0u64;
    let (blocks, tail) = bytes.as_chunks::<32>();
    for block in blocks {
        let (words, _) = block.as_chunks::<8>();
        s0 += u64::from_ne_bytes(words[0]).count_ones() as u64;
        s1 += u64::from_ne_bytes(words[1]).count_ones() as u64;
        s2 += u64::from_ne_bytes(words[2]).count_ones() as u64;
        s3 += u64::from_ne_bytes(words[3]).count_ones() as u64;
    }
    let mut total = s0 + s1 + s2 + s3;
    let (chunks, rem) = tail.as_chunks::<8>();
    for chunk in chunks {
        total += u64::from_ne_bytes(*chunk).count_ones() as u64;
    }
    for &b in rem {
        total += b.count_ones() as u64;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vpopcntdq,avx512vl,popcnt")]
unsafe fn popcount_bytes_avx512(bytes: &[u8]) -> u64 {
    use std::arch::x86_64::{
        _mm512_add_epi64, _mm512_loadu_si512, _mm512_popcnt_epi64, _mm512_reduce_add_epi64,
        _mm512_setzero_si512,
    };
    let (blocks, tail) = bytes.as_chunks::<64>();
    let mut acc = _mm512_setzero_si512();
    for block in blocks {
        // SAFETY: `block` points to 64 contiguous readable bytes.
        let v = unsafe { _mm512_loadu_si512(block.as_ptr().cast()) };
        acc = _mm512_add_epi64(acc, _mm512_popcnt_epi64(v));
    }
    let mut total = _mm512_reduce_add_epi64(acc) as u64;
    let (chunks, rem) = tail.as_chunks::<8>();
    for chunk in chunks {
        total += u64::from_ne_bytes(*chunk).count_ones() as u64;
    }
    for &b in rem {
        total += b.count_ones() as u64;
    }
    total
}

#[inline]
fn resolve_byte_range(len: usize, start_byte: i64, end_byte: i64) -> Option<(usize, usize)> {
    if len == 0 {
        return None;
    }
    let len_i64 = len as i64;
    let start = if start_byte < 0 {
        (len_i64 + start_byte).max(0)
    } else {
        start_byte
    };
    let end = if end_byte < 0 {
        len_i64 + end_byte
    } else {
        end_byte
    };
    if end < 0 || start >= len_i64 || start > end {
        return None;
    }
    let s = start as usize;
    let e = (end as usize).min(len - 1);
    Some((s, e))
}

#[inline]
pub fn find_bit_pos(bytes: &[u8], bit: bool, start_byte: usize, end_byte: usize) -> Option<u64> {
    if start_byte > end_byte || end_byte >= bytes.len() {
        return None;
    }
    let slice = &bytes[start_byte..=end_byte];
    let (chunks, rem) = slice.as_chunks::<8>();
    let mut offset = start_byte;

    for chunk in chunks {
        let raw = u64::from_le_bytes(*chunk);
        let word = if bit { raw } else { !raw };
        if word != 0 {
            return Some((offset as u64) * 8 + (word.trailing_zeros() as u64));
        }
        offset += 8;
    }

    for &b in rem {
        let masked = if bit { b } else { !b };
        if masked != 0 {
            return Some((offset as u64) * 8 + (masked.trailing_zeros() as u64));
        }
        offset += 1;
    }
    None
}

#[inline]
fn apply_mask_op_slice(dst: &mut [u8], op: BitOpKind, mask: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        let n = if op == BitOpKind::Not {
            dst.len()
        } else {
            dst.len().min(mask.len())
        };
        if n >= 64 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified by runtime feature detection.
            unsafe {
                apply_mask_op_avx2(dst, op, mask);
            }
            return;
        }
    }
    apply_mask_op_scalar(dst, op, mask);
}

fn apply_mask_op_scalar(dst: &mut [u8], op: BitOpKind, mask: &[u8]) {
    match op {
        BitOpKind::Not => {
            let (chunks, rem) = dst.as_chunks_mut::<8>();
            for chunk in chunks {
                *chunk = (!u64::from_ne_bytes(*chunk)).to_ne_bytes();
            }
            for b in rem {
                *b = !*b;
            }
        }
        BitOpKind::And => {
            let n = dst.len().min(mask.len());
            let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<8>();
            let (m_chunks, m_rem) = mask[..n].as_chunks::<8>();
            for (dc, mc) in d_chunks.iter_mut().zip(m_chunks.iter()) {
                *dc = (u64::from_ne_bytes(*dc) & u64::from_ne_bytes(*mc)).to_ne_bytes();
            }
            for (db, &mb) in d_rem.iter_mut().zip(m_rem.iter()) {
                *db &= mb;
            }
        }
        BitOpKind::Or => {
            let n = dst.len().min(mask.len());
            let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<8>();
            let (m_chunks, m_rem) = mask[..n].as_chunks::<8>();
            for (dc, mc) in d_chunks.iter_mut().zip(m_chunks.iter()) {
                *dc = (u64::from_ne_bytes(*dc) | u64::from_ne_bytes(*mc)).to_ne_bytes();
            }
            for (db, &mb) in d_rem.iter_mut().zip(m_rem.iter()) {
                *db |= mb;
            }
        }
        BitOpKind::Xor => {
            let n = dst.len().min(mask.len());
            let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<8>();
            let (m_chunks, m_rem) = mask[..n].as_chunks::<8>();
            for (dc, mc) in d_chunks.iter_mut().zip(m_chunks.iter()) {
                *dc = (u64::from_ne_bytes(*dc) ^ u64::from_ne_bytes(*mc)).to_ne_bytes();
            }
            for (db, &mb) in d_rem.iter_mut().zip(m_rem.iter()) {
                *db ^= mb;
            }
        }
        BitOpKind::AndNot => {
            let n = dst.len().min(mask.len());
            let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<8>();
            let (m_chunks, m_rem) = mask[..n].as_chunks::<8>();
            for (dc, mc) in d_chunks.iter_mut().zip(m_chunks.iter()) {
                *dc = (u64::from_ne_bytes(*dc) & !u64::from_ne_bytes(*mc)).to_ne_bytes();
            }
            for (db, &mb) in d_rem.iter_mut().zip(m_rem.iter()) {
                *db &= !mb;
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn apply_mask_op_avx2(dst: &mut [u8], op: BitOpKind, mask: &[u8]) {
    use std::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_andnot_si256, _mm256_loadu_si256, _mm256_or_si256,
        _mm256_set1_epi8, _mm256_storeu_si256, _mm256_xor_si256,
    };
    match op {
        BitOpKind::Not => {
            let ones = _mm256_set1_epi8(-1);
            let (chunks, rem) = dst.as_chunks_mut::<32>();
            for chunk in chunks {
                let ptr = chunk.as_mut_ptr().cast::<__m256i>();
                // SAFETY: `chunk` is 32 contiguous readable/writable bytes.
                unsafe {
                    let v = _mm256_loadu_si256(ptr);
                    _mm256_storeu_si256(ptr, _mm256_xor_si256(v, ones));
                }
            }
            apply_mask_op_scalar(rem, BitOpKind::Not, &[]);
        }
        BitOpKind::And => {
            let n = dst.len().min(mask.len());
            let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<32>();
            let (m_chunks, m_rem) = mask[..n].as_chunks::<32>();
            for (dc, mc) in d_chunks.iter_mut().zip(m_chunks.iter()) {
                let dp = dc.as_mut_ptr().cast::<__m256i>();
                let mp = mc.as_ptr().cast::<__m256i>();
                // SAFETY: Both slices have 32 contiguous bytes.
                unsafe {
                    let out = _mm256_and_si256(_mm256_loadu_si256(dp), _mm256_loadu_si256(mp));
                    _mm256_storeu_si256(dp, out);
                }
            }
            apply_mask_op_scalar(d_rem, BitOpKind::And, m_rem);
        }
        BitOpKind::Or => {
            let n = dst.len().min(mask.len());
            let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<32>();
            let (m_chunks, m_rem) = mask[..n].as_chunks::<32>();
            for (dc, mc) in d_chunks.iter_mut().zip(m_chunks.iter()) {
                let dp = dc.as_mut_ptr().cast::<__m256i>();
                let mp = mc.as_ptr().cast::<__m256i>();
                // SAFETY: Both slices have 32 contiguous bytes.
                unsafe {
                    let out = _mm256_or_si256(_mm256_loadu_si256(dp), _mm256_loadu_si256(mp));
                    _mm256_storeu_si256(dp, out);
                }
            }
            apply_mask_op_scalar(d_rem, BitOpKind::Or, m_rem);
        }
        BitOpKind::Xor => {
            let n = dst.len().min(mask.len());
            let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<32>();
            let (m_chunks, m_rem) = mask[..n].as_chunks::<32>();
            for (dc, mc) in d_chunks.iter_mut().zip(m_chunks.iter()) {
                let dp = dc.as_mut_ptr().cast::<__m256i>();
                let mp = mc.as_ptr().cast::<__m256i>();
                // SAFETY: Both slices have 32 contiguous bytes.
                unsafe {
                    let out = _mm256_xor_si256(_mm256_loadu_si256(dp), _mm256_loadu_si256(mp));
                    _mm256_storeu_si256(dp, out);
                }
            }
            apply_mask_op_scalar(d_rem, BitOpKind::Xor, m_rem);
        }
        BitOpKind::AndNot => {
            let n = dst.len().min(mask.len());
            let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<32>();
            let (m_chunks, m_rem) = mask[..n].as_chunks::<32>();
            for (dc, mc) in d_chunks.iter_mut().zip(m_chunks.iter()) {
                let dp = dc.as_mut_ptr().cast::<__m256i>();
                let mp = mc.as_ptr().cast::<__m256i>();
                // SAFETY: Both slices have 32 contiguous bytes.
                // Note: `_mm256_andnot_si256(a, b)` computes `(!a) & b` = `dst & !mask`.
                unsafe {
                    let out = _mm256_andnot_si256(_mm256_loadu_si256(mp), _mm256_loadu_si256(dp));
                    _mm256_storeu_si256(dp, out);
                }
            }
            apply_mask_op_scalar(d_rem, BitOpKind::AndNot, m_rem);
        }
    }
}

pub fn eval_bitop(op: BitOpKind, sources: &[&[u8]]) -> Result<Vec<u8>> {
    if sources.is_empty() {
        return Err(MetatronError::InvalidArgument(
            "bitop requires at least one source key".into(),
        ));
    }
    if op == BitOpKind::Not && sources.len() != 1 {
        return Err(MetatronError::InvalidArgument(
            "bitop NOT requires exactly one source key".into(),
        ));
    }
    let out_len = sources.iter().map(|s| s.len()).max().unwrap_or(0);
    if out_len > MAX_BITMAP_BYTES {
        return Err(MetatronError::InvalidArgument(format!(
            "bitmap size {out_len} exceeds max {MAX_BITMAP_BYTES} bytes"
        )));
    }
    if out_len == 0 {
        return Ok(Vec::new());
    }

    let mut acc = vec![0u8; out_len];
    let first = sources[0];
    acc[..first.len()].copy_from_slice(first);

    match op {
        BitOpKind::Not => {
            apply_mask_op_slice(&mut acc, BitOpKind::Not, &[]);
        }
        BitOpKind::And => {
            for &src in &sources[1..] {
                apply_mask_op_slice(&mut acc[..src.len()], BitOpKind::And, src);
                acc[src.len()..].fill(0);
            }
        }
        BitOpKind::Or | BitOpKind::Xor | BitOpKind::AndNot => {
            for &src in &sources[1..] {
                apply_mask_op_slice(&mut acc[..src.len()], op, src);
            }
        }
    }
    Ok(acc)
}

impl CoreShard {
    pub fn bit_set<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        bit_offset: u64,
        value: bool,
        opts: WriteOpts,
        probe: &mut P,
    ) -> Result<bool> {
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        if bit_offset >= MAX_BITMAP_BITS {
            return Err(MetatronError::InvalidArgument(format!(
                "bit offset {bit_offset} exceeds max {MAX_BITMAP_BITS}"
            )));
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

        let byte_idx = (bit_offset / 8) as usize;
        let bit_mask = 1u8 << (bit_offset & 7);
        let needed_len = byte_idx + 1;

        let now_ms = self.clock.now_ms();
        let existing = self.lookup_live_slot(ns_id, key, now_ms);

        if let Some(mut slot) = existing {
            if unpack_entry_kind(slot.tag_flags)? != EntryKind::Bitmap {
                return Err(MetatronError::InvalidArgument(
                    "entry kind mismatch for bitmap".into(),
                ));
            }
            let pinned = opts.pinned || is_slot_pinned(slot.tag_flags);
            let expire_ms = if opts.ttl_ms > 0 {
                now_ms.saturating_add(opts.ttl_ms)
            } else if !pinned && slot.expire_ms == 0 {
                now_ms.saturating_add(default_ttl_ms)
            } else {
                slot.expire_ms
            };

            let handle = SlabHandle(slot.slab_handle);
            let existing_len = self
                .cache_arena
                .get(handle, slot.key_len as usize)
                .map(|(_, v)| v.len())
                .unwrap_or(0);

            if existing_len >= needed_len && pinned == is_slot_pinned(slot.tag_flags) {
                let mut old_bit = false;
                if mode == NamespaceMode::Durable {
                    let mut wal_copy = self
                        .cache_arena
                        .get(handle, slot.key_len as usize)
                        .map(|(_, v)| v.to_vec())
                        .unwrap_or_default();
                    old_bit = (wal_copy[byte_idx] & bit_mask) != 0;
                    if value {
                        wal_copy[byte_idx] |= bit_mask;
                    } else {
                        wal_copy[byte_idx] &= !bit_mask;
                    }
                    self.wal_buf.clear();
                    encode_wal_bitmap_set(&mut self.wal_buf, pinned, expire_ms, key, &wal_copy);
                    self.commit_wal_buf(ns_id, WalOp::BitmapOp, probe)?;
                }
                if let Some(val_mut) = self.cache_arena.get_mut_val(handle, slot.key_len as usize) {
                    old_bit = (val_mut[byte_idx] & bit_mask) != 0;
                    if value {
                        val_mut[byte_idx] |= bit_mask;
                    } else {
                        val_mut[byte_idx] &= !bit_mask;
                    }
                }
                if slot.expire_ms != expire_ms {
                    slot.expire_ms = expire_ms;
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
                }
                probe.add_simd_probe_steps(1);
                return Ok(old_bit);
            }

            let mut buf = self
                .cache_arena
                .get(handle, slot.key_len as usize)
                .map(|(_, v)| v.to_vec())
                .unwrap_or_default();
            if buf.len() < needed_len {
                buf.resize(needed_len, 0);
            }
            let old_bit = (buf[byte_idx] & bit_mask) != 0;
            if value {
                buf[byte_idx] |= bit_mask;
            } else {
                buf[byte_idx] &= !bit_mask;
            }
            let wal_op = if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_bitmap_set(&mut self.wal_buf, pinned, expire_ms, key, &buf);
                Some(WalOp::BitmapOp)
            } else {
                None
            };
            self.store_cache_entry(
                CacheWrite {
                    ns_id,
                    key,
                    val: &buf,
                    kind: EntryKind::Bitmap,
                    pinned,
                    expire_ms,
                    wal_op,
                },
                probe,
            )?;
            return Ok(old_bit);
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
        let mut buf = vec![0u8; needed_len];
        if value {
            buf[byte_idx] |= bit_mask;
        }
        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_bitmap_set(&mut self.wal_buf, opts.pinned, expire_ms, key, &buf);
            Some(WalOp::BitmapOp)
        } else {
            None
        };
        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: &buf,
                kind: EntryKind::Bitmap,
                pinned: opts.pinned,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(false)
    }

    pub fn bit_get<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        bit_offset: u64,
        probe: &mut P,
    ) -> Result<bool> {
        let _ = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        if bit_offset >= MAX_BITMAP_BITS {
            return Err(MetatronError::InvalidArgument(format!(
                "bit offset {bit_offset} exceeds max {MAX_BITMAP_BITS}"
            )));
        }
        probe.set_owner_core(self.core_id as u16);
        probe.add_simd_probe_steps(1);
        self.metrics.kv_ops_total.fetch_add(1, Ordering::Relaxed);

        let now_ms = self.clock.now_ms();
        let Some(slot) = self.lookup_live_slot(ns_id, key, now_ms) else {
            return Ok(false);
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Bitmap {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for bitmap".into(),
            ));
        }
        let Some((_, bytes)) = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
        else {
            return Ok(false);
        };
        let byte_idx = (bit_offset / 8) as usize;
        if byte_idx >= bytes.len() {
            return Ok(false);
        }
        let bit_mask = 1u8 << (bit_offset & 7);
        Ok((bytes[byte_idx] & bit_mask) != 0)
    }

    pub fn bit_count<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        start_byte: i64,
        end_byte: i64,
        probe: &mut P,
    ) -> Result<u64> {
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
            return Ok(0);
        };
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Bitmap {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for bitmap".into(),
            ));
        }
        let Some((_, bytes)) = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
        else {
            return Ok(0);
        };
        let Some((s, e)) = resolve_byte_range(bytes.len(), start_byte, end_byte) else {
            return Ok(0);
        };
        Ok(popcount_bytes(&bytes[s..=e]))
    }

    pub fn bit_pos<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        bit: bool,
        start_byte: i64,
        end_byte: i64,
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
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Bitmap {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for bitmap".into(),
            ));
        }
        let Some((_, bytes)) = self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
        else {
            return Ok(None);
        };
        let Some((s, e)) = resolve_byte_range(bytes.len(), start_byte, end_byte) else {
            return Ok(None);
        };
        Ok(find_bit_pos(bytes, bit, s, e))
    }

    pub fn bit_mask<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        params: BitMaskParams<'_>,
        probe: &mut P,
    ) -> Result<BitMaskOutcome> {
        let BitMaskParams {
            byte_offset,
            op,
            mask,
            opts,
        } = params;
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        if op != BitOpKind::Not && mask.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "bitmask payload must not be empty".into(),
            ));
        }
        let start = byte_offset as usize;
        let needed_len = start
            .checked_add(mask.len())
            .ok_or_else(|| MetatronError::InvalidArgument("bitmask offset overflow".into()))?;
        if needed_len > MAX_BITMAP_BYTES {
            return Err(MetatronError::InvalidArgument(format!(
                "bitmask target length {needed_len} exceeds max {MAX_BITMAP_BYTES} bytes"
            )));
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
        let existing = self.lookup_live_slot(ns_id, key, now_ms);

        if let Some(mut slot) = existing {
            if unpack_entry_kind(slot.tag_flags)? != EntryKind::Bitmap {
                return Err(MetatronError::InvalidArgument(
                    "entry kind mismatch for bitmap".into(),
                ));
            }
            let pinned = opts.pinned || is_slot_pinned(slot.tag_flags);
            let expire_ms = if opts.ttl_ms > 0 {
                now_ms.saturating_add(opts.ttl_ms)
            } else if !pinned && slot.expire_ms == 0 {
                now_ms.saturating_add(default_ttl_ms)
            } else {
                slot.expire_ms
            };

            let handle = SlabHandle(slot.slab_handle);
            let existing_len = self
                .cache_arena
                .get(handle, slot.key_len as usize)
                .map(|(_, v)| v.len())
                .unwrap_or(0);

            let (window_end, target_len) = if op == BitOpKind::Not && mask.is_empty() {
                if start >= existing_len {
                    return Ok(BitMaskOutcome {
                        previous: Vec::new(),
                        current: Vec::new(),
                        popcount: self
                            .cache_arena
                            .get(handle, slot.key_len as usize)
                            .map(|(_, v)| popcount_bytes(v))
                            .unwrap_or(0),
                    });
                }
                (existing_len, existing_len)
            } else {
                (needed_len, existing_len.max(needed_len))
            };

            if existing_len >= target_len && pinned == is_slot_pinned(slot.tag_flags) {
                if mode == NamespaceMode::Durable {
                    let mut wal_copy = self
                        .cache_arena
                        .get(handle, slot.key_len as usize)
                        .map(|(_, v)| v.to_vec())
                        .unwrap_or_default();
                    apply_mask_op_slice(&mut wal_copy[start..window_end], op, mask);
                    self.wal_buf.clear();
                    encode_wal_bitmap_set(&mut self.wal_buf, pinned, expire_ms, key, &wal_copy);
                    self.commit_wal_buf(ns_id, WalOp::BitmapOp, probe)?;
                }
                let (previous, current, popcount) = if let Some(val_mut) =
                    self.cache_arena.get_mut_val(handle, slot.key_len as usize)
                {
                    let prev = val_mut[start..window_end].to_vec();
                    apply_mask_op_slice(&mut val_mut[start..window_end], op, mask);
                    let cur = val_mut[start..window_end].to_vec();
                    let pop = popcount_bytes(val_mut);
                    (prev, cur, pop)
                } else {
                    (Vec::new(), Vec::new(), 0)
                };
                if slot.expire_ms != expire_ms {
                    slot.expire_ms = expire_ms;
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
                }
                probe.add_simd_probe_steps(1);
                return Ok(BitMaskOutcome {
                    previous,
                    current,
                    popcount,
                });
            }

            let mut buf = self
                .cache_arena
                .get(handle, slot.key_len as usize)
                .map(|(_, v)| v.to_vec())
                .unwrap_or_default();
            if buf.len() < target_len {
                buf.resize(target_len, 0);
            }
            let previous = buf[start..window_end].to_vec();
            apply_mask_op_slice(&mut buf[start..window_end], op, mask);
            let current = buf[start..window_end].to_vec();
            let popcount = popcount_bytes(&buf);

            let wal_op = if mode == NamespaceMode::Durable {
                self.wal_buf.clear();
                encode_wal_bitmap_set(&mut self.wal_buf, pinned, expire_ms, key, &buf);
                Some(WalOp::BitmapOp)
            } else {
                None
            };
            self.store_cache_entry(
                CacheWrite {
                    ns_id,
                    key,
                    val: &buf,
                    kind: EntryKind::Bitmap,
                    pinned,
                    expire_ms,
                    wal_op,
                },
                probe,
            )?;
            return Ok(BitMaskOutcome {
                previous,
                current,
                popcount,
            });
        }

        if op == BitOpKind::Not && mask.is_empty() {
            return Ok(BitMaskOutcome {
                previous: Vec::new(),
                current: Vec::new(),
                popcount: 0,
            });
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

        let mut buf = vec![0u8; needed_len];
        let previous = vec![0u8; mask.len()];
        apply_mask_op_slice(&mut buf[start..needed_len], op, mask);
        let current = buf[start..needed_len].to_vec();
        let popcount = popcount_bytes(&buf);

        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_bitmap_set(&mut self.wal_buf, opts.pinned, expire_ms, key, &buf);
            Some(WalOp::BitmapOp)
        } else {
            None
        };
        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: &buf,
                kind: EntryKind::Bitmap,
                pinned: opts.pinned,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok(BitMaskOutcome {
            previous,
            current,
            popcount,
        })
    }

    pub fn bit_raw_get<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        probe: &mut P,
    ) -> Result<Vec<u8>> {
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
        if unpack_entry_kind(slot.tag_flags)? != EntryKind::Bitmap {
            return Err(MetatronError::InvalidArgument(
                "entry kind mismatch for bitmap".into(),
            ));
        }
        Ok(self
            .cache_arena
            .get(SlabHandle(slot.slab_handle), slot.key_len as usize)
            .map(|(_, v)| v.to_vec())
            .unwrap_or_default())
    }

    pub fn bit_store_raw<P: OpProbe>(
        &mut self,
        ns_id: NsId,
        key: &[u8],
        bytes: &[u8],
        opts: WriteOpts,
        probe: &mut P,
    ) -> Result<(u64, u64)> {
        let (mode, _, default_ttl_ms) = self.ns_spec(ns_id)?;
        if key.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "key must not be empty".into(),
            ));
        }
        if bytes.len() > MAX_BITMAP_BYTES {
            return Err(MetatronError::InvalidArgument(format!(
                "bitmap size {} exceeds max {MAX_BITMAP_BYTES} bytes",
                bytes.len()
            )));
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

        if let Some(mut slot) = self.lookup_live_slot(ns_id, key, now_ms)
            && unpack_entry_kind(slot.tag_flags)? == EntryKind::Bitmap
            && is_slot_pinned(slot.tag_flags) == opts.pinned
        {
            let handle = SlabHandle(slot.slab_handle);
            let same_len = self
                .cache_arena
                .get(handle, slot.key_len as usize)
                .is_some_and(|(_, v)| v.len() == bytes.len());
            if same_len {
                if mode == NamespaceMode::Durable {
                    self.wal_buf.clear();
                    encode_wal_bitmap_set(&mut self.wal_buf, opts.pinned, expire_ms, key, bytes);
                    self.commit_wal_buf(ns_id, WalOp::BitmapOp, probe)?;
                }
                if let Some(val_mut) = self.cache_arena.get_mut_val(handle, slot.key_len as usize) {
                    val_mut.copy_from_slice(bytes);
                }
                if slot.expire_ms != expire_ms {
                    slot.expire_ms = expire_ms;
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
                }
                probe.add_simd_probe_steps(1);
                return Ok((bytes.len() as u64, popcount_bytes(bytes)));
            }
        }

        let wal_op = if mode == NamespaceMode::Durable {
            self.wal_buf.clear();
            encode_wal_bitmap_set(&mut self.wal_buf, opts.pinned, expire_ms, key, bytes);
            Some(WalOp::BitmapOp)
        } else {
            None
        };
        self.store_cache_entry(
            CacheWrite {
                ns_id,
                key,
                val: bytes,
                kind: EntryKind::Bitmap,
                pinned: opts.pinned,
                expire_ms,
                wal_op,
            },
            probe,
        )?;
        Ok((bytes.len() as u64, popcount_bytes(bytes)))
    }
}
