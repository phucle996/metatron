use std::fs::File;
use std::io::Write;
use std::path::Path;

use metatron_core::{MetatronError, NsId, Result, crc32c, epoch_secs};
use metatron_engine::SnapshotItem;
use serde::{Deserialize, Serialize};

use crate::chunk::{
    BackupChunk, BackupChunkConfig, MAX_CHUNK_RAW_BYTES, build_core_chunks, decode_chunk_items,
    item_ns_id,
};

pub const ARCHIVE_MAGIC: [u8; 4] = *b"MTRB";
pub const ARCHIVE_VERSION: u16 = 1;

const ARCHIVE_HEADER_LEN: usize = 20;
const CHUNK_RECORD_HEADER_LEN: usize = 18;
const ARCHIVE_FOOTER_LEN: usize = 4;
#[cfg(target_arch = "x86_64")]
const NT_COPY_THRESHOLD: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSummary {
    pub chunks: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
}

pub fn assemble_archive(chunks: &[BackupChunk]) -> Result<Vec<u8>> {
    let chunk_count = u32::try_from(chunks.len())
        .map_err(|_| MetatronError::InvalidArgument("chunk count exceeds u32".into()))?;

    let mut total_len = ARCHIVE_HEADER_LEN
        .checked_add(ARCHIVE_FOOTER_LEN)
        .ok_or_else(|| MetatronError::InvalidArgument("archive size overflow".into()))?;
    for chunk in chunks {
        let comp_len = chunk.compressed.len();
        if u32::try_from(comp_len).is_err() {
            return Err(MetatronError::InvalidArgument(
                "compressed chunk exceeds u32".into(),
            ));
        }
        total_len = total_len
            .checked_add(CHUNK_RECORD_HEADER_LEN)
            .and_then(|n| n.checked_add(comp_len))
            .ok_or_else(|| MetatronError::InvalidArgument("archive size overflow".into()))?;
    }

    let mut out = vec![0u8; total_len];
    out[0..4].copy_from_slice(&ARCHIVE_MAGIC);
    out[4..6].copy_from_slice(&ARCHIVE_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..16].copy_from_slice(&epoch_secs().to_le_bytes());
    out[16..20].copy_from_slice(&chunk_count.to_le_bytes());

    let mut off = ARCHIVE_HEADER_LEN;
    for chunk in chunks {
        out[off..off + 2].copy_from_slice(&chunk.core_id.to_le_bytes());
        out[off + 2..off + 6].copy_from_slice(&chunk.chunk_seq.to_le_bytes());
        out[off + 6..off + 10].copy_from_slice(&chunk.raw_len.to_le_bytes());
        out[off + 10..off + 14].copy_from_slice(&(chunk.compressed.len() as u32).to_le_bytes());
        out[off + 14..off + 18].copy_from_slice(&chunk.crc32c.to_le_bytes());
        off += CHUNK_RECORD_HEADER_LEN;

        let body_len = chunk.compressed.len();
        copy_chunk_body(&mut out[off..off + body_len], &chunk.compressed);
        off += body_len;
    }

    let footer_crc = crc32c(&out[..off]);
    out[off..off + ARCHIVE_FOOTER_LEN].copy_from_slice(&footer_crc.to_le_bytes());
    Ok(out)
}

pub fn parse_archive(bytes: &[u8]) -> Result<Vec<BackupChunk>> {
    if bytes.len() < ARCHIVE_HEADER_LEN + ARCHIVE_FOOTER_LEN {
        return Err(MetatronError::CorruptData(
            "archive shorter than minimum header + footer".into(),
        ));
    }
    if bytes[0..4] != ARCHIVE_MAGIC {
        return Err(MetatronError::CorruptData(
            "invalid archive magic (expected MTRB)".into(),
        ));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != ARCHIVE_VERSION {
        return Err(MetatronError::CorruptData(format!(
            "unsupported archive version: {version}"
        )));
    }
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    if flags != 0 {
        return Err(MetatronError::CorruptData(format!(
            "unsupported archive flags: {flags:#06x}"
        )));
    }

    let body_end = bytes.len() - ARCHIVE_FOOTER_LEN;
    let expected_footer = u32::from_le_bytes([
        bytes[body_end],
        bytes[body_end + 1],
        bytes[body_end + 2],
        bytes[body_end + 3],
    ]);
    let actual_footer = crc32c(&bytes[..body_end]);
    if actual_footer != expected_footer {
        return Err(MetatronError::CorruptData(format!(
            "archive footer crc32c mismatch: expected {expected_footer:#010x}, got {actual_footer:#010x}"
        )));
    }

    let chunk_count = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let max_possible = (body_end - ARCHIVE_HEADER_LEN) / CHUNK_RECORD_HEADER_LEN;
    if chunk_count > max_possible {
        return Err(MetatronError::CorruptData(format!(
            "archive chunk_count ({chunk_count}) exceeds payload bounds"
        )));
    }

    let mut chunks = Vec::with_capacity(chunk_count);
    let mut off = ARCHIVE_HEADER_LEN;
    for _ in 0..chunk_count {
        if body_end - off < CHUNK_RECORD_HEADER_LEN {
            return Err(MetatronError::CorruptData(
                "truncated chunk record header in archive".into(),
            ));
        }
        let core_id = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        let chunk_seq = u32::from_le_bytes([
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
        ]);
        let raw_len = u32::from_le_bytes([
            bytes[off + 6],
            bytes[off + 7],
            bytes[off + 8],
            bytes[off + 9],
        ]);
        let comp_len = u32::from_le_bytes([
            bytes[off + 10],
            bytes[off + 11],
            bytes[off + 12],
            bytes[off + 13],
        ]) as usize;
        let chunk_crc = u32::from_le_bytes([
            bytes[off + 14],
            bytes[off + 15],
            bytes[off + 16],
            bytes[off + 17],
        ]);
        off += CHUNK_RECORD_HEADER_LEN;

        if raw_len as usize > MAX_CHUNK_RAW_BYTES {
            return Err(MetatronError::CorruptData(format!(
                "chunk (core {core_id}, seq {chunk_seq}) raw_len ({raw_len}) exceeds limit"
            )));
        }
        if body_end - off < comp_len {
            return Err(MetatronError::CorruptData(
                "truncated chunk compressed payload in archive".into(),
            ));
        }
        let compressed = &bytes[off..off + comp_len];
        let actual_chunk_crc = crc32c(compressed);
        if actual_chunk_crc != chunk_crc {
            return Err(MetatronError::CorruptData(format!(
                "chunk (core {core_id}, seq {chunk_seq}) crc32c mismatch: expected {chunk_crc:#010x}, got {actual_chunk_crc:#010x}"
            )));
        }
        off += comp_len;

        chunks.push(BackupChunk {
            core_id,
            chunk_seq,
            raw_len,
            compressed: compressed.to_vec(),
            crc32c: chunk_crc,
        });
    }

    if off != body_end {
        return Err(MetatronError::CorruptData(format!(
            "unexpected trailing bytes in archive body: {}",
            body_end - off
        )));
    }

    Ok(chunks)
}

pub fn write_local_backup(
    target_path: &Path,
    items_by_core: &[(u16, Vec<SnapshotItem>)],
    cfg: &BackupChunkConfig,
) -> Result<BackupSummary> {
    let (archive, summary) = build_archive_for_cores(items_by_core, cfg)?;
    let mut file = File::create(target_path)?;
    file.write_all(&archive)?;
    file.sync_all()?;
    Ok(summary)
}

pub fn read_local_backup(source_path: &Path, ns_filter: Option<NsId>) -> Result<Vec<SnapshotItem>> {
    let bytes = std::fs::read(source_path)?;
    decode_archive_items(&bytes, ns_filter)
}

pub(crate) fn build_archive_for_cores(
    items_by_core: &[(u16, Vec<SnapshotItem>)],
    cfg: &BackupChunkConfig,
) -> Result<(Vec<u8>, BackupSummary)> {
    cfg.validate()?;
    let mut all_chunks = Vec::new();
    let mut raw_bytes = 0u64;

    for (core_id, items) in items_by_core {
        let core_chunks = build_core_chunks(*core_id, items, cfg)?;
        for chunk in &core_chunks {
            raw_bytes = raw_bytes.saturating_add(u64::from(chunk.raw_len));
        }
        all_chunks.extend(core_chunks);
    }

    let archive = assemble_archive(&all_chunks)?;
    let summary = BackupSummary {
        chunks: all_chunks.len(),
        raw_bytes,
        archive_bytes: archive.len() as u64,
    };
    Ok((archive, summary))
}

pub(crate) fn decode_archive_items(
    bytes: &[u8],
    ns_filter: Option<NsId>,
) -> Result<Vec<SnapshotItem>> {
    let chunks = parse_archive(bytes)?;
    let mut items = Vec::new();
    for chunk in &chunks {
        let decoded = decode_chunk_items(chunk)?;
        match ns_filter {
            Some(target_ns) => {
                items.extend(decoded.into_iter().filter(|it| item_ns_id(it) == target_ns));
            }
            None => items.extend(decoded),
        }
    }
    Ok(items)
}

fn copy_chunk_body(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    #[cfg(target_arch = "x86_64")]
    {
        if src.len() >= NT_COPY_THRESHOLD {
            // SAFETY: dst and src are non-overlapping slices of identical length src.len().
            unsafe { nt_copy_x86_64(dst.as_mut_ptr(), src.as_ptr(), src.len()) };
            return;
        }
    }
    dst.copy_from_slice(src);
}

#[cfg(target_arch = "x86_64")]
unsafe fn nt_copy_x86_64(dst: *mut u8, src: *const u8, len: usize) {
    use std::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_sfence, _mm_stream_si128};

    let misalign = (dst as usize) & 63;
    let head = if misalign == 0 {
        0
    } else {
        (64 - misalign).min(len)
    };
    // SAFETY: Caller guarantees non-overlapping valid ranges of length `len`; head <= len.
    unsafe {
        if head > 0 {
            std::ptr::copy_nonoverlapping(src, dst, head);
        }
        let dst_aligned = dst.add(head);
        let src_cur = src.add(head);
        let rem = len - head;
        let bulk = rem & !63;

        if std::arch::is_x86_feature_detected!("avx2") {
            nt_copy_avx2_aligned(dst_aligned, src_cur, bulk);
        } else {
            let mut off = 0usize;
            while off < bulk {
                let s = src_cur.add(off);
                let d = dst_aligned.add(off);
                let v0 = _mm_loadu_si128(s.cast::<__m128i>());
                let v1 = _mm_loadu_si128(s.add(16).cast::<__m128i>());
                let v2 = _mm_loadu_si128(s.add(32).cast::<__m128i>());
                let v3 = _mm_loadu_si128(s.add(48).cast::<__m128i>());
                _mm_stream_si128(d.cast::<__m128i>(), v0);
                _mm_stream_si128(d.add(16).cast::<__m128i>(), v1);
                _mm_stream_si128(d.add(32).cast::<__m128i>(), v2);
                _mm_stream_si128(d.add(48).cast::<__m128i>(), v3);
                off += 64;
            }
        }
        // QUIRK: Weakly-ordered non-temporal streaming stores must be fenced before CRC32C reads.
        _mm_sfence();

        let tail = rem - bulk;
        if tail > 0 {
            std::ptr::copy_nonoverlapping(src_cur.add(bulk), dst_aligned.add(bulk), tail);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn nt_copy_avx2_aligned(dst: *mut u8, src: *const u8, bulk: usize) {
    use std::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_stream_si256};

    let mut off = 0usize;
    while off < bulk {
        // SAFETY: Caller guarantees dst is 64-byte aligned (thus 32-byte aligned) and both
        // pointers cover at least `bulk` bytes (a multiple of 64).
        unsafe {
            let s = src.add(off);
            let d = dst.add(off);
            let v0 = _mm256_loadu_si256(s.cast::<__m256i>());
            let v1 = _mm256_loadu_si256(s.add(32).cast::<__m256i>());
            _mm256_stream_si256(d.cast::<__m256i>(), v0);
            _mm256_stream_si256(d.add(32).cast::<__m256i>(), v1);
        }
        off += 64;
    }
}
