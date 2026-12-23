use std::time::{Duration, Instant};

use metatron_core::{MetatronError, NsId, Result, crc32c};
use metatron_engine::SnapshotItem;
use serde::{Deserialize, Serialize};

pub const MAX_CHUNK_RAW_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_CHUNK_SIZE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_CHUNK_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupChunk {
    pub core_id: u16,
    pub chunk_seq: u32,
    pub raw_len: u32,
    pub compressed: Vec<u8>,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupChunkConfig {
    pub chunk_size_bytes: usize,
    pub chunk_timeout_ms: u64,
    pub zstd_level: i32,
}

impl Default for BackupChunkConfig {
    fn default() -> Self {
        Self {
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            chunk_timeout_ms: DEFAULT_CHUNK_TIMEOUT_MS,
            zstd_level: DEFAULT_ZSTD_LEVEL,
        }
    }
}

impl BackupChunkConfig {
    pub fn validate(&self) -> Result<()> {
        if self.chunk_size_bytes == 0 || self.chunk_size_bytes > MAX_CHUNK_RAW_BYTES {
            return Err(MetatronError::InvalidArgument(format!(
                "chunk_size_bytes ({}) must be in 1..={MAX_CHUNK_RAW_BYTES}",
                self.chunk_size_bytes
            )));
        }
        if self.chunk_timeout_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "chunk_timeout_ms must be > 0".into(),
            ));
        }
        let range = zstd::compression_level_range();
        if !range.contains(&self.zstd_level) {
            return Err(MetatronError::InvalidArgument(format!(
                "zstd_level ({}) must be in {}..={}",
                self.zstd_level,
                range.start(),
                range.end()
            )));
        }
        Ok(())
    }
}

pub fn build_core_chunks(
    core_id: u16,
    items: &[SnapshotItem],
    cfg: &BackupChunkConfig,
) -> Result<Vec<BackupChunk>> {
    cfg.validate()?;
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let deadline = Instant::now() + Duration::from_millis(cfg.chunk_timeout_ms);
    let mut stage = Vec::with_capacity(cfg.chunk_size_bytes.min(64 * 1024));
    let mut chunks = Vec::new();
    let mut chunk_seq = 0u32;

    for item in items {
        if Instant::now() > deadline {
            return Err(MetatronError::Busy(format!(
                "core {core_id} backup chunk deadline exceeded ({} ms)",
                cfg.chunk_timeout_ms
            )));
        }

        let encoded = item.encode();
        let record_len = encoded.len().checked_add(4).ok_or_else(|| {
            MetatronError::InvalidArgument("snapshot item length overflow".into())
        })?;
        if record_len > MAX_CHUNK_RAW_BYTES {
            return Err(MetatronError::InvalidArgument(format!(
                "snapshot item ({record_len} bytes) exceeds max chunk size ({MAX_CHUNK_RAW_BYTES})"
            )));
        }

        if !stage.is_empty() && stage.len().saturating_add(record_len) > cfg.chunk_size_bytes {
            chunks.push(compress_stage(core_id, chunk_seq, &stage, cfg.zstd_level)?);
            chunk_seq = chunk_seq
                .checked_add(1)
                .ok_or_else(|| MetatronError::Internal("chunk_seq overflow".into()))?;
            stage.clear();
            if Instant::now() > deadline {
                return Err(MetatronError::Busy(format!(
                    "core {core_id} backup chunk deadline exceeded ({} ms)",
                    cfg.chunk_timeout_ms
                )));
            }
        }

        stage.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        stage.extend_from_slice(&encoded);
    }

    if !stage.is_empty() {
        if Instant::now() > deadline {
            return Err(MetatronError::Busy(format!(
                "core {core_id} backup chunk deadline exceeded ({} ms)",
                cfg.chunk_timeout_ms
            )));
        }
        chunks.push(compress_stage(core_id, chunk_seq, &stage, cfg.zstd_level)?);
    }

    Ok(chunks)
}

pub fn decode_chunk_items(chunk: &BackupChunk) -> Result<Vec<SnapshotItem>> {
    let actual_crc = crc32c(&chunk.compressed);
    if actual_crc != chunk.crc32c {
        return Err(MetatronError::CorruptData(format!(
            "chunk (core {}, seq {}) crc32c mismatch: expected {:#010x}, got {:#010x}",
            chunk.core_id, chunk.chunk_seq, chunk.crc32c, actual_crc
        )));
    }

    let raw_len = chunk.raw_len as usize;
    if raw_len > MAX_CHUNK_RAW_BYTES {
        return Err(MetatronError::CorruptData(format!(
            "chunk (core {}, seq {}) raw_len ({raw_len}) exceeds limit ({MAX_CHUNK_RAW_BYTES})",
            chunk.core_id, chunk.chunk_seq
        )));
    }
    if raw_len == 0 {
        return Ok(Vec::new());
    }

    let raw = zstd::bulk::decompress(&chunk.compressed, raw_len).map_err(|e| {
        MetatronError::CorruptData(format!(
            "chunk (core {}, seq {}) zstd decompress failed: {e}",
            chunk.core_id, chunk.chunk_seq
        ))
    })?;
    if raw.len() != raw_len {
        return Err(MetatronError::CorruptData(format!(
            "chunk (core {}, seq {}) raw_len mismatch: header {raw_len}, actual {}",
            chunk.core_id,
            chunk.chunk_seq,
            raw.len()
        )));
    }

    let mut items = Vec::new();
    let mut off = 0usize;
    while off < raw.len() {
        if raw.len() - off < 4 {
            return Err(MetatronError::CorruptData(
                "truncated snapshot item length prefix in chunk".into(),
            ));
        }
        let item_len =
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize;
        off += 4;
        if raw.len() - off < item_len {
            return Err(MetatronError::CorruptData(
                "truncated snapshot item payload in chunk".into(),
            ));
        }
        items.push(SnapshotItem::decode(&raw[off..off + item_len])?);
        off += item_len;
    }

    Ok(items)
}

pub(crate) fn item_ns_id(item: &SnapshotItem) -> NsId {
    match item {
        SnapshotItem::Namespace(spec) => spec.ns_id,
        SnapshotItem::Entry { ns_id, .. } | SnapshotItem::QueueJob { ns_id, .. } => *ns_id,
    }
}

fn compress_stage(
    core_id: u16,
    chunk_seq: u32,
    raw: &[u8],
    zstd_level: i32,
) -> Result<BackupChunk> {
    let raw_len = u32::try_from(raw.len())
        .map_err(|_| MetatronError::InvalidArgument("chunk raw_len exceeds u32".into()))?;
    let compressed = zstd::bulk::compress(raw, zstd_level)
        .map_err(|e| MetatronError::Internal(format!("zstd compress failed: {e}")))?;
    let checksum = crc32c(&compressed);
    Ok(BackupChunk {
        core_id,
        chunk_seq,
        raw_len,
        compressed,
        crc32c: checksum,
    })
}
