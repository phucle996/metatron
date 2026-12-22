pub mod error;
pub mod ids;
pub mod wire;

pub use error::{MetatronError, Result};
pub use ids::{
    BitOpKind, EntryKind, JobId, JobPriority, NamespaceMode, NamespaceSpec, NsId, PermMask,
    QueueId, SYSTEM_NS_ID,
};
pub use wire::{
    FLAG_ANALYZE, FLAG_CACHE_SKIPPED_PRESSURE, FLAG_CHUNK_ABORT, FLAG_CHUNK_END, FLAG_CHUNK_MORE,
    FLAG_CRC32C, FLAG_DEDUP_CACHE_HIT, FLAG_PERF, FLAG_ZSTD, MTR1_HEADER_LEN, MTR1_MAGIC,
    MTR1_MAX_FRAME_LEN, MTR1_VERSION, MtrOp,
};
