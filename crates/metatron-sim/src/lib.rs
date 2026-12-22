use std::sync::Arc;

use metatron_core::{CoreClock, NamespaceMode, NamespaceSpec, NsId};
use metatron_engine::{CoreShard, SnapshotItem};
use metatron_mem::MemoryPressureMonitor;
use metatron_observability::CoreMetricsShard;
use metatron_wal::WalWriter;

#[derive(Debug, Clone, Copy)]
pub struct SimRng {
    state: u64,
}

impl SimRng {
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() % (bound as u64)) as usize
    }

    #[inline]
    pub fn range_u64(&mut self, min: u64, max_inclusive: u64) -> u64 {
        if max_inclusive <= min {
            return min;
        }
        let span = max_inclusive - min;
        if span == u64::MAX {
            return self.next_u64();
        }
        min + (self.next_u64() % (span + 1))
    }

    #[inline]
    pub fn gen_bool(&mut self, pct: u8) -> bool {
        (self.next_u64() % 100) < u64::from(pct)
    }

    pub fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut i = 0usize;
        while i < dst.len() {
            let word = self.next_u64().to_le_bytes();
            let take = (dst.len() - i).min(8);
            dst[i..i + take].copy_from_slice(&word[..take]);
            i += take;
        }
    }

    pub fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }
}

pub struct SimHarness;

impl SimHarness {
    pub fn new_shard(total_ram_bytes: u64, start_ms: u64, wal: Option<WalWriter>) -> CoreShard {
        let pressure = Arc::new(MemoryPressureMonitor::default());
        let metrics = Arc::new(CoreMetricsShard::new());
        CoreShard::new_with_clock(
            0,
            total_ram_bytes,
            CoreClock::new_manual(start_ms),
            wal,
            pressure,
            metrics,
        )
    }

    pub fn make_ns(
        id: u32,
        mode: NamespaceMode,
        ram_limit_bytes: u64,
        default_ttl_ms: u64,
    ) -> NamespaceSpec {
        NamespaceSpec {
            ns_id: NsId(id),
            name: format!("ns_{id}"),
            mode,
            ram_limit_bytes,
            default_ttl_ms,
        }
    }

    pub fn canonical_snapshot(shard: &CoreShard, ns_filter: Option<NsId>) -> Vec<SnapshotItem> {
        let mut items = shard.export_snapshot(ns_filter);
        items.sort_by(|a, b| snapshot_sort_key(a).cmp(&snapshot_sort_key(b)));
        items
    }
}

fn snapshot_sort_key(item: &SnapshotItem) -> (u8, u32, &[u8], u64) {
    match item {
        SnapshotItem::Namespace(spec) => (0, spec.ns_id.0, spec.name.as_bytes(), 0),
        SnapshotItem::Entry { ns_id, key, .. } => (1, ns_id.0, key.as_slice(), 0),
        SnapshotItem::QueueJob {
            ns_id,
            queue,
            job_id,
            ..
        } => (2, ns_id.0, queue.as_bytes(), job_id.0),
    }
}
