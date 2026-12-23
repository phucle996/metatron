mod client;
mod cluster;
mod crc32c;
mod error;
pub mod ffi;
mod payload;
mod wire;

#[cfg(test)]
mod tests;

pub use client::MetatronClient;
pub use cluster::{MetatronClusterClient, ReadPreference};
pub use crc32c::{crc32c, crc32c_append};
pub use error::{Error, Result};
pub use payload::{
    AuthReq, AuthResp, BitCountReq, BitCountResp, BitGetReq, BitMaskReq, BitMaskResp, BitOpReq,
    BitOpResp, BitPosReq, BitPosResp, BitSetReq, BoolResp, CasReq, CasResp, ClusterNodeEndpoint,
    ClusterSlotsResp, DurablePartitionRoute, ErrResp, HDelReq, HGetReq, HSetReq, IncrReq, IncrResp,
    KeyReq, LeaseAcquireReq, LeaseReleaseReq, LeaseRenewReq, LeaseResp, MGetReq, MGetResp, MSetReq,
    QAckReq, QAckResp, QDlqItem, QDlqPeekReq, QDlqPeekResp, QDlqRequeueReq, QEnqueueReq,
    QEnqueueResp, QLeaseJobReq, QLeaseJobResp, QNackReq, QStatsReq, QStatsResp, RateLimitReq,
    RateLimitResp, SetReq, TouchReq, TtlResp, ValueResp, WirePayload, ZAddReq, ZRangeReq,
    ZRangeResp, ZRemReq,
};
pub use wire::{
    BitOpKind, CHUNK_FLAGS_MASK, CLUSTER_SLOTS, ChunkStatus, ChunkStreamState, FLAG_ANALYZE,
    FLAG_CACHE_SKIPPED_PRESSURE, FLAG_CHUNK_ABORT, FLAG_CHUNK_END, FLAG_CHUNK_MORE, FLAG_CRC32C,
    FLAG_DEDUP_CACHE_HIT, FLAG_PERF, FLAG_READ_REPLICA, FLAG_ZSTD, JobPriority, MTR1_HEADER_LEN,
    MTR1_MAGIC, MTR1_MAX_FRAME_LEN, MTR1_VERSION, MtrFrame, MtrHeader, MtrOp, PERM_ADMIN, PERM_ALL,
    PERM_ANALYZE, PERM_BACKUP, PERM_NONE, PERM_PERF, PERM_QUEUE, PERM_READ, PERM_WRITE,
    encode_frame, encode_frame_into, fast_hash_bytes, fast_hash_u64, read_frame, read_frame_bytes,
    route_key_slot, write_frame,
};
