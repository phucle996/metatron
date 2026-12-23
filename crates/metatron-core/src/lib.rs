pub mod algo;
pub mod mem;
pub mod sys;
pub mod types;

#[cfg(test)]
mod tests;

pub use algo::{
    crc32c, crc32c_append, fast_hash_bytes, fast_hash_key, fast_hash_u64, fast_range,
    route_key_core, route_key_slot, route_queue_core, route_queue_slot,
};
pub use mem::{AlignedBuf, CachePadded, SpscRing, align_up, prefetch_read_l1, prefetch_read_l2};
pub use sys::{
    CoreClock, CpuSimdIsa, HardwareProfile, IoPath, boot_probe, coarse_clock_ns,
    configure_frontline_thread, configure_logistics_thread, epoch_millis, epoch_secs,
    pin_thread_to_core,
};
pub use types::{
    BitOpKind, CLUSTER_SLOTS, EntryKind, FENCING_SEQ_MASK, FLAG_ANALYZE,
    FLAG_CACHE_SKIPPED_PRESSURE, FLAG_CHUNK_ABORT, FLAG_CHUNK_END, FLAG_CHUNK_MORE, FLAG_CRC32C,
    FLAG_DEDUP_CACHE_HIT, FLAG_PERF, FLAG_READ_REPLICA, FLAG_ZSTD, JobId, JobPriority,
    MTR1_HEADER_LEN, MTR1_MAGIC, MTR1_MAX_FRAME_LEN, MTR1_VERSION, MetatronError, MtrOp,
    NamespaceMode, NamespaceSpec, NodeId, NsId, PermMask, QueueId, ReplRole, ReplicationMode,
    Result, SYSTEM_NS_ID, decode_fencing_epoch, encode_fencing_token,
};
