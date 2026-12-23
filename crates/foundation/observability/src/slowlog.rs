use metatron_core::{NsId, epoch_millis};
use serde::{Deserialize, Serialize};

pub const SLOW_LOG_CAPACITY: usize = 64;
const KEY_PREVIEW_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlowQueryEntry {
    pub id: u64,
    pub ts_ms: u64,
    pub duration_us: u64,
    pub ns_id: NsId,
    pub core_id: u16,
    pub op: u16,
    pub key_preview: String,
}

pub struct SlowQueryRing {
    threshold_us: u64,
    next_id: u64,
    write_pos: usize,
    len: usize,
    entries: [Option<SlowQueryEntry>; SLOW_LOG_CAPACITY],
}

impl SlowQueryRing {
    pub fn new(threshold_us: u64) -> Self {
        Self {
            threshold_us,
            next_id: 1,
            write_pos: 0,
            len: 0,
            entries: std::array::from_fn(|_| None),
        }
    }

    #[inline]
    pub fn threshold_us(&self) -> u64 {
        self.threshold_us
    }

    #[inline]
    pub fn set_threshold_us(&mut self, threshold_us: u64) {
        self.threshold_us = threshold_us;
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn record(
        &mut self,
        ns_id: NsId,
        core_id: u16,
        op: u16,
        duration_us: u64,
        key: &[u8],
    ) -> bool {
        if duration_us < self.threshold_us {
            return false;
        }
        let preview_len = key.len().min(KEY_PREVIEW_MAX);
        let entry = SlowQueryEntry {
            id: self.next_id,
            ts_ms: epoch_millis(),
            duration_us,
            ns_id,
            core_id,
            op,
            key_preview: String::from_utf8_lossy(&key[..preview_len]).into_owned(),
        };
        self.next_id = self.next_id.saturating_add(1);
        self.entries[self.write_pos] = Some(entry);
        self.write_pos = (self.write_pos + 1) % SLOW_LOG_CAPACITY;
        if self.len < SLOW_LOG_CAPACITY {
            self.len += 1;
        }
        true
    }

    pub fn recent(&self, limit: usize) -> Vec<SlowQueryEntry> {
        let count = limit.min(self.len);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let idx = (self.write_pos + SLOW_LOG_CAPACITY - 1 - i) % SLOW_LOG_CAPACITY;
            if let Some(entry) = &self.entries[idx] {
                out.push(entry.clone());
            }
        }
        out
    }

    pub fn entries(&self) -> Vec<SlowQueryEntry> {
        self.recent(self.len)
    }

    pub fn clear(&mut self) {
        self.entries.fill(None);
        self.write_pos = 0;
        self.len = 0;
    }
}
