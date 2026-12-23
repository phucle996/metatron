use std::mem::size_of;

use metatron_core::{MetatronError, NsId};

use crate::pressure::{MemoryPressureMonitor, parse_cgroup_v2, parse_proc_meminfo};
use crate::slab::{
    LARGE_CLASS, MAX_LARGE_ALLOC, NUM_SIZE_CLASSES, SIZE_CLASSES, SLAB_PAGE_SIZE, SlabArena,
    SlabHandle, size_class_for,
};
use crate::table::{
    CTRL_DELETED, CTRL_EMPTY, ShardTable, TableSlot, match_group_empty_or_deleted, match_group_h2,
};
use crate::wheel::{HierarchicalTimingWheel, TimerEntry, TimerKind};

#[test]
fn slab_handle_pack_unpack() {
    assert!(SlabHandle::NULL.is_null());
    let h = SlabHandle::pack(11, 0x00AB_CDEF, 2047, 42);
    assert!(!h.is_null());
    assert_eq!(h.class(), 11);
    assert_eq!(h.page(), 0x00AB_CDEF);
    assert_eq!(h.slot(), 2047);
    assert_eq!(h.generation(), 42);
}

#[test]
fn slab_alloc_get_mut_free_aba_reclaim() {
    let ns1 = NsId(1);
    let ns2 = NsId(2);
    let mut arena = SlabArena::new(8 * 1024 * 1024);

    assert_eq!(size_class_for(0), Some(0));
    assert_eq!(size_class_for(32), Some(0));
    assert_eq!(size_class_for(33), Some(1));
    assert_eq!(size_class_for(75), Some(2)); // 96B intermediate class
    assert_eq!(size_class_for(160), Some(4)); // 192B intermediate class
    assert_eq!(size_class_for(320), Some(6)); // 384B intermediate class
    assert_eq!(
        size_class_for(SLAB_PAGE_SIZE),
        Some((NUM_SIZE_CLASSES - 1) as u8)
    );
    assert_eq!(size_class_for(SLAB_PAGE_SIZE + 1), Some(LARGE_CLASS));
    assert_eq!(size_class_for(MAX_LARGE_ALLOC), Some(LARGE_CLASS));
    assert_eq!(size_class_for(MAX_LARGE_ALLOC + 1), None);

    let h1 = arena.alloc(ns1, 1024 * 1024, b"user:1", b"alice").unwrap();
    assert_eq!(h1.class(), 0);
    assert_eq!(arena.ns_used_bytes(ns1), SIZE_CLASSES[0] as u64);
    assert_eq!(arena.get(h1, 6), Some((&b"user:1"[..], &b"alice"[..])));
    assert_eq!(arena.get_key(h1), Some(&b"user:1"[..]));

    arena.get_mut_val(h1, 6).unwrap().copy_from_slice(b"ALICE");
    assert_eq!(arena.get(h1, 6), Some((&b"user:1"[..], &b"ALICE"[..])));

    assert!(arena.free(ns1, h1));
    assert!(!arena.free(ns1, h1));
    assert_eq!(arena.get(h1, 6), None);
    assert_eq!(arena.ns_used_bytes(ns1), 0);

    let h2 = arena.alloc(ns1, 1024 * 1024, b"user:2", b"bob").unwrap();
    assert_eq!(h2.page(), h1.page());
    assert_eq!(h2.slot(), h1.slot());
    assert_ne!(h2.generation(), h1.generation());
    assert_eq!(arena.get(h1, 6), None);
    assert_eq!(arena.get(h2, 6), Some((&b"user:2"[..], &b"bob"[..])));

    assert!(arena.free(ns1, h2));
    assert_eq!(arena.resident_page_count(), 1);
    assert_eq!(arena.reclaim_empty_pages(), 1);
    assert_eq!(arena.resident_page_count(), 0);
    assert_eq!(arena.reclaim_empty_pages(), 0);

    let h3 = arena.alloc(ns2, 1024 * 1024, b"cold", b"reuse").unwrap();
    assert_eq!(arena.resident_page_count(), 1);
    assert_eq!(arena.get(h3, 4), Some((&b"cold"[..], &b"reuse"[..])));
    assert!(arena.free(ns2, h3));

    let large_val = vec![0xABu8; 100_000];
    let hl = arena
        .alloc(ns2, 2 * 1024 * 1024, b"big", &large_val)
        .unwrap();
    assert_eq!(hl.class(), LARGE_CLASS);
    let (lk, lv) = arena.get(hl, 3).unwrap();
    assert_eq!(lk, b"big");
    assert_eq!(lv, large_val.as_slice());
    assert!(arena.free(ns2, hl));
    assert_eq!(arena.get(hl, 3), None);
    assert_eq!(arena.total_used_bytes(), 0);
}

#[test]
fn slab_quota_and_hard_limit() {
    let ns1 = NsId(1);
    let ns2 = NsId(2);
    let mut arena = SlabArena::new(96);

    let h1 = arena.alloc(ns1, 64, b"k1", b"v1").unwrap();
    let h2 = arena.alloc(ns1, 64, b"k2", b"v2").unwrap();
    let err = arena.alloc(ns1, 64, b"k3", b"v3").unwrap_err();
    assert!(matches!(err, MetatronError::QuotaExceeded(_)));

    let h3 = arena.alloc(ns2, 128, b"k3", b"v3").unwrap();
    let err = arena.alloc(ns2, 128, b"k4", b"v4").unwrap_err();
    assert!(matches!(err, MetatronError::MemoryPressure(_)));

    assert!(arena.free(ns1, h1));
    assert!(arena.free(ns1, h2));
    assert!(arena.free(ns2, h3));
    assert_eq!(arena.total_used_bytes(), 0);
}

#[test]
fn table_layout_and_simd_group_match() {
    assert_eq!(size_of::<TableSlot>(), 24);

    let mut ctrl = [CTRL_EMPTY; 16];
    ctrl[0] = 0x15;
    ctrl[3] = CTRL_DELETED;
    ctrl[7] = 0x15;
    ctrl[15] = 0x7F;

    // SAFETY: ctrl is a 16-byte array valid for reading 16 contiguous bytes.
    let h2_mask = unsafe { match_group_h2(ctrl.as_ptr(), 0x15) };
    assert_eq!(h2_mask, (1 << 0) | (1 << 7));

    // SAFETY: ctrl is a 16-byte array valid for reading 16 contiguous bytes.
    let avail_mask = unsafe { match_group_empty_or_deleted(ctrl.as_ptr()) };
    let expected_occupied = (1u16 << 0) | (1u16 << 7) | (1u16 << 15);
    assert_eq!(avail_mask, !expected_occupied);
}

#[test]
fn table_crud_ttl_incremental_resize_and_handle_remove() {
    let ns = NsId(7);
    let mut arena = SlabArena::new(16 * 1024 * 1024);
    let mut table = ShardTable::new();

    let count = 300usize;
    let mut handles = Vec::with_capacity(count);
    let mut saw_migrating = false;

    for i in 0..count {
        let key = format!("key-{i:04}");
        let val = format!("val-{i:04}");
        let h = arena
            .alloc(ns, 16 * 1024 * 1024, key.as_bytes(), val.as_bytes())
            .unwrap();
        let expire_ms = if i % 10 == 0 { 1000 } else { 0 };
        let slot = TableSlot {
            ns_id: ns.0,
            tag_flags: 1,
            key_len: key.len() as u16,
            slab_handle: h.0,
            expire_ms,
        };
        assert!(
            table
                .insert_or_update(&arena, slot, key.as_bytes())
                .is_none()
        );
        if table.is_migrating() {
            saw_migrating = true;
        }
        handles.push((key, val, h));
    }

    assert!(saw_migrating);
    assert_eq!(table.len(), count);
    assert!(table.capacity() >= 512);

    for (i, (key, val, h)) in handles.iter().enumerate() {
        let got = table.get(&arena, ns, key.as_bytes(), 500).unwrap();
        assert_eq!(got.slab_handle, h.0);
        let (_, stored_val) = arena.get(*h, key.len()).unwrap();
        assert_eq!(stored_val, val.as_bytes());
        if i % 10 == 0 {
            assert!(table.get(&arena, ns, key.as_bytes(), 1000).is_none());
        }
    }

    let live_at_1000 = table.iter_live_slots(1000).count();
    assert_eq!(live_at_1000, count - count / 10);

    let update_key = b"key-0001";
    let new_h = arena
        .alloc(ns, 16 * 1024 * 1024, update_key, b"updated")
        .unwrap();
    let prev = table
        .insert_or_update(
            &arena,
            TableSlot {
                ns_id: ns.0,
                tag_flags: 2,
                key_len: update_key.len() as u16,
                slab_handle: new_h.0,
                expire_ms: 0,
            },
            update_key,
        )
        .unwrap();
    assert_eq!(prev.slab_handle, handles[1].2.0);
    assert!(arena.free(ns, SlabHandle(prev.slab_handle)));

    let removed = table.remove_if_handle(&arena, ns, new_h).unwrap();
    assert_eq!(removed.slab_handle, new_h.0);
    assert!(arena.free(ns, new_h));

    let removed2 = table.remove_by_handle(ns, handles[2].2).unwrap();
    assert_eq!(removed2.slab_handle, handles[2].2.0);
    assert!(table.remove(&arena, ns, handles[3].0.as_bytes()).is_some());
}

#[test]
fn timing_wheel_5_levels_and_overflow() {
    let start = 255u64;
    let mut wheel = HierarchicalTimingWheel::new(start);
    let deadlines: [u64; 10] = [
        255,
        256,
        511,
        512,
        16_384,
        16_640,
        1_048_576 + 77,
        67_108_864 + 333,
        (1u64 << 32) - 1,
        (1u64 << 32) + 500,
    ];

    for (idx, &dl) in deadlines.iter().enumerate() {
        wheel.schedule(TimerEntry {
            expire_ms: dl,
            ns_id: NsId(1),
            kind: match idx % 3 {
                0 => TimerKind::KvExpire,
                1 => TimerKind::QueueDelay,
                _ => TimerKind::QueueLease,
            },
            target_id: idx as u64,
            aux: dl,
        });
    }
    assert_eq!(wheel.len(), deadlines.len());

    let mut fired = Vec::new();
    let checkpoints = [
        255u64,
        256,
        511,
        512,
        16_384,
        16_640,
        1_048_576 + 77,
        67_108_864 + 333,
        (1u64 << 32) - 1,
        (1u64 << 32) + 500,
    ];

    for &cp in &checkpoints {
        let mut step_fired = Vec::new();
        let n = wheel.advance(cp, &mut |e| step_fired.push(e));
        assert_eq!(n, 1, "expected 1 fire at checkpoint {cp}");
        assert_eq!(step_fired[0].expire_ms, cp);
        fired.push(step_fired[0].expire_ms);
    }

    assert_eq!(fired, deadlines);
    assert!(wheel.is_empty());
    assert_eq!(wheel.advance((1u64 << 32) + 1000, &mut |_| {}), 0);
}

#[test]
fn memory_pressure_hysteresis_and_parsers() {
    let mon = MemoryPressureMonitor::default();
    assert!(mon.cache_admit());

    assert!(mon.apply_sample(88, 100));
    assert_eq!(mon.used_pct(), 88);

    assert!(!mon.apply_sample(90, 100));
    assert!(!mon.cache_admit());

    assert!(!mon.apply_sample(87, 100));
    assert!(!mon.cache_admit());

    assert!(mon.apply_sample(85, 100));
    assert!(mon.cache_admit());

    assert_eq!(mon.queue_reserve_bytes(10), 10);
    assert_eq!(mon.kernel_commit_bytes(5), 5);

    assert_eq!(parse_cgroup_v2("1024\n", "max\n"), None);
    assert_eq!(parse_cgroup_v2("4096\n", "8192\n"), Some((4096, 8192)));

    let meminfo =
        "MemTotal:       16384000 kB\nMemFree:         2000000 kB\nMemAvailable:    8192000 kB\n";
    let (used, total) = parse_proc_meminfo(meminfo).unwrap();
    assert_eq!(total, 16_384_000 * 1024);
    assert_eq!(used, (16_384_000 - 8_192_000) * 1024);

    let (_u, t, pct) = mon.sample_os();
    assert!(t > 0);
    assert!(pct <= 100);
}
