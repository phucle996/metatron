use std::collections::VecDeque;

use metatron_core::NsId;
use metatron_wal::{WalOp, WalRecord};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplWalEntry {
    pub epoch: u64,
    pub lsn: u64,
    pub ns_id: NsId,
    pub op: WalOp,
    pub payload: Vec<u8>,
}

impl ReplWalEntry {
    pub fn from_wal(epoch: u64, rec: WalRecord) -> Self {
        Self {
            epoch,
            lsn: rec.lsn,
            ns_id: rec.ns_id,
            op: rec.op,
            payload: rec.payload,
        }
    }

    pub fn to_wal(&self) -> WalRecord {
        WalRecord {
            lsn: self.lsn,
            ns_id: self.ns_id,
            op: self.op,
            payload: self.payload.clone(),
        }
    }

    pub fn approx_bytes(&self) -> usize {
        32 + self.payload.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacklogGap {
    pub requested_lsn: u64,
    pub oldest_lsn: u64,
    pub latest_lsn: u64,
}

pub struct ReplBacklogRing {
    entries: VecDeque<ReplWalEntry>,
    used_bytes: usize,
    max_bytes: usize,
    latest_lsn: u64,
}

impl ReplBacklogRing {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            used_bytes: 0,
            max_bytes: max_bytes.max(4096),
            latest_lsn: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub fn oldest_lsn(&self) -> u64 {
        self.entries.front().map_or(self.latest_lsn, |e| e.lsn)
    }

    #[inline]
    pub fn latest_lsn(&self) -> u64 {
        self.latest_lsn
    }

    pub fn push(&mut self, entry: ReplWalEntry) {
        let size = entry.approx_bytes();
        if entry.lsn > self.latest_lsn {
            self.latest_lsn = entry.lsn;
        }
        self.entries.push_back(entry);
        self.used_bytes = self.used_bytes.saturating_add(size);

        while self.used_bytes > self.max_bytes && self.entries.len() > 1 {
            if let Some(old) = self.entries.pop_front() {
                self.used_bytes = self.used_bytes.saturating_sub(old.approx_bytes());
            }
        }
    }

    pub fn slice_from(
        &self,
        from_lsn: u64,
        max_entries: usize,
    ) -> std::result::Result<Vec<ReplWalEntry>, BacklogGap> {
        if from_lsn > self.latest_lsn {
            return Ok(Vec::new());
        }
        if self.entries.is_empty() {
            if from_lsn == self.latest_lsn.saturating_add(1) || self.latest_lsn == 0 {
                return Ok(Vec::new());
            }
            return Err(BacklogGap {
                requested_lsn: from_lsn,
                oldest_lsn: self.latest_lsn,
                latest_lsn: self.latest_lsn,
            });
        }
        let oldest = self.entries.front().map_or(0, |e| e.lsn);
        if from_lsn < oldest {
            return Err(BacklogGap {
                requested_lsn: from_lsn,
                oldest_lsn: oldest,
                latest_lsn: self.latest_lsn,
            });
        }
        let mut out = Vec::new();
        for e in &self.entries {
            if e.lsn >= from_lsn {
                out.push(e.clone());
                if out.len() >= max_entries {
                    break;
                }
            }
        }
        Ok(out)
    }
}
