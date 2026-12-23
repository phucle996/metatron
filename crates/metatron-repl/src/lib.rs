pub mod backlog;
pub mod protocol;

#[cfg(test)]
mod tests;

pub use backlog::{BacklogGap, ReplBacklogRing, ReplWalEntry};
pub use protocol::{
    PrimaryShardRepl, ReplAckMsg, ReplAppendBatchMsg, ReplFenceMsg, ReplHelloMsg, ReplPeerPhase,
    ReplPeerProgress, ReplPlan, ReplSnapshotChunkMsg, ReplicaShardRepl, build_durable_snapshot,
    decode_snapshot_chunk,
};
