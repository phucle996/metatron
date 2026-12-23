use std::collections::BTreeMap;

use metatron_backup::{BackupChunkConfig, build_core_chunks, decode_chunk_items};
use metatron_core::{MetatronError, NsId, ReplRole, Result};
use metatron_engine::{CoreShard, SnapshotItem};
use metatron_wal::WalRecord;

use crate::backlog::{ReplBacklogRing, ReplWalEntry};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplPeerPhase {
    Handshake,
    SnapshotSync,
    Streaming,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplPeerProgress {
    pub replica_node_id: u32,
    pub phase: ReplPeerPhase,
    pub acked_lsn: u64,
    pub acked_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplHelloMsg {
    pub replica_node_id: u32,
    pub shard_id: u16,
    pub replica_epoch: u64,
    pub last_applied_lsn: u64,
    pub core_count: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplSnapshotChunkMsg {
    pub term_epoch: u64,
    pub shard_id: u16,
    pub snapshot_lsn: u64,
    pub chunk_seq: u32,
    pub is_last: bool,
    pub raw_len: u32,
    pub crc32c: u32,
    pub compressed: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplAppendBatchMsg {
    pub term_epoch: u64,
    pub shard_id: u16,
    pub entries: Vec<ReplWalEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplAckMsg {
    pub replica_node_id: u32,
    pub term_epoch: u64,
    pub shard_id: u16,
    pub applied_lsn: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplFenceMsg {
    pub new_epoch: u64,
    pub new_primary_node_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplPlan {
    SendDelta(ReplAppendBatchMsg),
    NeedFullSnapshot { snapshot_lsn: u64 },
}

pub struct PrimaryShardRepl {
    shard_id: u16,
    role: ReplRole,
    term_epoch: u64,
    backlog: ReplBacklogRing,
    peers: BTreeMap<u32, ReplPeerProgress>,
}

impl PrimaryShardRepl {
    pub fn new(shard_id: u16, term_epoch: u64, backlog_max_bytes: usize) -> Self {
        Self {
            shard_id,
            role: ReplRole::Primary,
            term_epoch: term_epoch.max(1),
            backlog: ReplBacklogRing::new(backlog_max_bytes),
            peers: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn shard_id(&self) -> u16 {
        self.shard_id
    }

    #[inline]
    pub fn role(&self) -> ReplRole {
        self.role
    }

    #[inline]
    pub fn term_epoch(&self) -> u64 {
        self.term_epoch
    }

    #[inline]
    pub fn latest_lsn(&self) -> u64 {
        self.backlog.latest_lsn()
    }

    #[inline]
    pub fn peers(&self) -> &BTreeMap<u32, ReplPeerProgress> {
        &self.peers
    }

    pub fn ensure_writable(&self) -> Result<()> {
        if self.role != ReplRole::Primary && self.role != ReplRole::Standalone {
            return Err(MetatronError::NotLeader { leader_hint: None });
        }
        Ok(())
    }

    pub fn fence(&mut self, msg: ReplFenceMsg) -> bool {
        if msg.new_epoch > self.term_epoch {
            self.term_epoch = msg.new_epoch;
            self.role = ReplRole::Fenced;
            true
        } else {
            false
        }
    }

    pub fn promote(&mut self, new_epoch: u64, shard: &mut CoreShard) -> Result<()> {
        if new_epoch <= self.term_epoch && self.role == ReplRole::Fenced {
            return Err(MetatronError::FencingMismatch {
                expected: self.term_epoch + 1,
                actual: new_epoch,
            });
        }
        self.term_epoch = new_epoch.max(self.term_epoch);
        self.role = ReplRole::Primary;
        shard.set_fencing_epoch(self.term_epoch);
        Ok(())
    }

    pub fn record_wal(&mut self, rec: WalRecord) -> Result<()> {
        self.ensure_writable()?;
        self.backlog
            .push(ReplWalEntry::from_wal(self.term_epoch, rec));
        Ok(())
    }

    pub fn handle_hello(&mut self, hello: &ReplHelloMsg, max_batch: usize) -> Result<ReplPlan> {
        self.ensure_writable()?;
        if hello.shard_id != self.shard_id {
            return Err(MetatronError::InvalidArgument(format!(
                "shard_id mismatch: expected {}, got {}",
                self.shard_id, hello.shard_id
            )));
        }

        let peer = self
            .peers
            .entry(hello.replica_node_id)
            .or_insert_with(|| ReplPeerProgress {
                replica_node_id: hello.replica_node_id,
                phase: ReplPeerPhase::Handshake,
                acked_lsn: 0,
                acked_epoch: 0,
            });

        if hello.replica_epoch == self.term_epoch && hello.last_applied_lsn > 0 {
            let next_lsn = hello.last_applied_lsn.saturating_add(1);
            if let Ok(entries) = self.backlog.slice_from(next_lsn, max_batch) {
                peer.phase = ReplPeerPhase::Streaming;
                peer.acked_lsn = hello.last_applied_lsn;
                peer.acked_epoch = hello.replica_epoch;
                return Ok(ReplPlan::SendDelta(ReplAppendBatchMsg {
                    term_epoch: self.term_epoch,
                    shard_id: self.shard_id,
                    entries,
                }));
            }
        }

        if hello.last_applied_lsn == 0 && self.backlog.latest_lsn() == 0 {
            peer.phase = ReplPeerPhase::Streaming;
            peer.acked_epoch = self.term_epoch;
            return Ok(ReplPlan::SendDelta(ReplAppendBatchMsg {
                term_epoch: self.term_epoch,
                shard_id: self.shard_id,
                entries: Vec::new(),
            }));
        }

        peer.phase = ReplPeerPhase::SnapshotSync;
        Ok(ReplPlan::NeedFullSnapshot {
            snapshot_lsn: self.backlog.latest_lsn(),
        })
    }

    pub fn poll_delta(&self, replica_node_id: u32, max_batch: usize) -> Result<ReplPlan> {
        self.ensure_writable()?;
        let acked = self.peers.get(&replica_node_id).map_or(0, |p| p.acked_lsn);
        let next_lsn = acked.saturating_add(1);
        match self.backlog.slice_from(next_lsn, max_batch) {
            Ok(entries) => Ok(ReplPlan::SendDelta(ReplAppendBatchMsg {
                term_epoch: self.term_epoch,
                shard_id: self.shard_id,
                entries,
            })),
            Err(_) => Ok(ReplPlan::NeedFullSnapshot {
                snapshot_lsn: self.backlog.latest_lsn(),
            }),
        }
    }

    pub fn handle_ack(&mut self, ack: ReplAckMsg) -> Result<()> {
        if ack.term_epoch > self.term_epoch {
            self.term_epoch = ack.term_epoch;
            self.role = ReplRole::Fenced;
            return Err(MetatronError::NotLeader { leader_hint: None });
        }
        if ack.term_epoch < self.term_epoch {
            return Ok(());
        }
        let peer = self
            .peers
            .entry(ack.replica_node_id)
            .or_insert_with(|| ReplPeerProgress {
                replica_node_id: ack.replica_node_id,
                phase: ReplPeerPhase::Streaming,
                acked_lsn: 0,
                acked_epoch: ack.term_epoch,
            });
        peer.phase = ReplPeerPhase::Streaming;
        peer.acked_epoch = ack.term_epoch;
        if ack.applied_lsn > peer.acked_lsn {
            peer.acked_lsn = ack.applied_lsn;
        }
        Ok(())
    }

    pub fn is_semisync_satisfied(&self, lsn: u64, required_replica_acks: usize) -> bool {
        if required_replica_acks == 0 {
            return true;
        }
        let acked_count = self
            .peers
            .values()
            .filter(|p| p.acked_epoch == self.term_epoch && p.acked_lsn >= lsn)
            .count();
        acked_count >= required_replica_acks
    }
}

pub struct ReplicaShardRepl {
    replica_node_id: u32,
    shard_id: u16,
    term_epoch: u64,
    applied_lsn: u64,
    pending_snapshot_items: Vec<SnapshotItem>,
    in_snapshot: bool,
}

impl ReplicaShardRepl {
    pub fn new(replica_node_id: u32, shard_id: u16) -> Self {
        Self {
            replica_node_id,
            shard_id,
            term_epoch: 0,
            applied_lsn: 0,
            pending_snapshot_items: Vec::new(),
            in_snapshot: false,
        }
    }

    #[inline]
    pub fn term_epoch(&self) -> u64 {
        self.term_epoch
    }

    #[inline]
    pub fn applied_lsn(&self) -> u64 {
        self.applied_lsn
    }

    pub fn build_hello(&self, core_count: u16) -> ReplHelloMsg {
        ReplHelloMsg {
            replica_node_id: self.replica_node_id,
            shard_id: self.shard_id,
            replica_epoch: self.term_epoch,
            last_applied_lsn: self.applied_lsn,
            core_count,
        }
    }

    pub fn apply_snapshot_chunk(
        &mut self,
        shard: &mut CoreShard,
        chunk: &ReplSnapshotChunkMsg,
    ) -> Result<Option<ReplAckMsg>> {
        if chunk.term_epoch < self.term_epoch {
            return Err(MetatronError::FencingMismatch {
                expected: self.term_epoch,
                actual: chunk.term_epoch,
            });
        }
        if chunk.term_epoch > self.term_epoch || chunk.chunk_seq == 0 {
            self.term_epoch = chunk.term_epoch;
            self.pending_snapshot_items.clear();
            self.in_snapshot = true;
            shard.set_fencing_epoch(self.term_epoch);
        }
        let items = decode_snapshot_chunk(chunk)?;
        self.pending_snapshot_items.extend(items);

        if chunk.is_last {
            let all = std::mem::take(&mut self.pending_snapshot_items);
            self.in_snapshot = false;
            shard.import_snapshot(&all)?;
            self.applied_lsn = chunk.snapshot_lsn;
            return Ok(Some(ReplAckMsg {
                replica_node_id: self.replica_node_id,
                term_epoch: self.term_epoch,
                shard_id: self.shard_id,
                applied_lsn: self.applied_lsn,
            }));
        }
        Ok(None)
    }

    pub fn apply_append_batch(
        &mut self,
        shard: &mut CoreShard,
        batch: &ReplAppendBatchMsg,
    ) -> Result<ReplAckMsg> {
        if batch.term_epoch < self.term_epoch {
            return Err(MetatronError::FencingMismatch {
                expected: self.term_epoch,
                actual: batch.term_epoch,
            });
        }
        if self.in_snapshot {
            return Err(MetatronError::Busy(
                "replica is still receiving full snapshot".into(),
            ));
        }
        if batch.term_epoch > self.term_epoch {
            self.term_epoch = batch.term_epoch;
            shard.set_fencing_epoch(self.term_epoch);
        }

        let mut records = Vec::with_capacity(batch.entries.len());
        let mut max_lsn = self.applied_lsn;
        for entry in &batch.entries {
            if entry.lsn <= self.applied_lsn {
                continue;
            }
            if entry.lsn > max_lsn {
                max_lsn = entry.lsn;
            }
            records.push(entry.to_wal());
        }

        if !records.is_empty() {
            shard.replay_wal(&records)?;
            self.applied_lsn = max_lsn;
        }

        Ok(ReplAckMsg {
            replica_node_id: self.replica_node_id,
            term_epoch: self.term_epoch,
            shard_id: self.shard_id,
            applied_lsn: self.applied_lsn,
        })
    }
}

pub fn build_durable_snapshot(
    shard: &CoreShard,
    term_epoch: u64,
    snapshot_lsn: u64,
    ns_filter: Option<NsId>,
    chunk_cfg: &BackupChunkConfig,
) -> Result<Vec<ReplSnapshotChunkMsg>> {
    let items = shard.export_durable_snapshot(ns_filter);
    let shard_id = shard.core_id() as u16;
    if items.is_empty() {
        let compressed = zstd::bulk::compress(&[], chunk_cfg.zstd_level)
            .map_err(|e| MetatronError::Internal(format!("zstd compress empty snapshot: {e}")))?;
        let crc = metatron_core::crc32c(&compressed);
        return Ok(vec![ReplSnapshotChunkMsg {
            term_epoch,
            shard_id,
            snapshot_lsn,
            chunk_seq: 0,
            is_last: true,
            raw_len: 0,
            crc32c: crc,
            compressed,
        }]);
    }
    let chunks = build_core_chunks(shard_id, &items, chunk_cfg)?;
    let total = chunks.len();
    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(idx, c)| ReplSnapshotChunkMsg {
            term_epoch,
            shard_id,
            snapshot_lsn,
            chunk_seq: c.chunk_seq,
            is_last: idx + 1 == total,
            raw_len: c.raw_len,
            crc32c: c.crc32c,
            compressed: c.compressed,
        })
        .collect())
}

pub fn decode_snapshot_chunk(chunk: &ReplSnapshotChunkMsg) -> Result<Vec<SnapshotItem>> {
    let bchunk = metatron_backup::BackupChunk {
        core_id: chunk.shard_id,
        chunk_seq: chunk.chunk_seq,
        raw_len: chunk.raw_len,
        crc32c: chunk.crc32c,
        compressed: chunk.compressed.clone(),
    };
    if chunk.raw_len == 0 {
        let actual = metatron_core::crc32c(&chunk.compressed);
        if actual != chunk.crc32c {
            return Err(MetatronError::CorruptData(
                "empty snapshot chunk crc mismatch".into(),
            ));
        }
        return Ok(Vec::new());
    }
    decode_chunk_items(&bchunk)
}
