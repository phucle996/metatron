use crate::sys::ns_to_ms_nodiv;
use crate::{
    AlignedBuf, CoreClock, EntryKind, JobPriority, NamespaceMode, NamespaceSpec, NsId, PermMask,
    SpscRing, boot_probe, crc32c, fast_hash_key, route_key_core,
};

#[test]
fn clock_nodiv_exact() {
    for &ms in &[0u64, 1, 7, 255, 1_000, 60_000, 86_400_000, 4_294_967_296] {
        assert_eq!(ns_to_ms_nodiv(ms * 1_000_000), ms);
        assert_eq!(ns_to_ms_nodiv(ms * 1_000_000 + 999_999), ms);
    }
    let mut clk = CoreClock::new_manual(100);
    assert_eq!(clk.now_ms(), 100);
    assert_eq!(clk.advance_manual(50), 150);
}

#[test]
fn crc_hash_and_routing() {
    let c = crc32c(b"metatron-in-ram");
    assert_eq!(c, crc32c(b"metatron-in-ram"));
    assert_ne!(c, crc32c(b"metatron-in-ra!"));
    assert_ne!(fast_hash_key(NsId(1), b"k"), fast_hash_key(NsId(2), b"k"));
    assert!(route_key_core(NsId(3), b"agent:job:1", 16) < 16);
}

#[test]
fn types_and_mem() {
    let hw = boot_probe();
    assert!(hw.core_count >= 1);
    assert!(
        PermMask::ALL.contains(
            PermMask::QUEUE
                .union(PermMask::ANALYZE)
                .union(PermMask::PERF)
        )
    );
    assert_eq!(EntryKind::from_u8(1).unwrap(), EntryKind::RateLimit);
    assert_eq!(JobPriority::High.as_index(), 0);

    let ns = NamespaceSpec {
        ns_id: NsId(1),
        name: "app".into(),
        mode: NamespaceMode::Durable,
        ram_limit_bytes: 64 * 1024 * 1024,
        default_ttl_ms: 300_000,
    };
    assert!(ns.validate().is_ok());

    let buf = AlignedBuf::zeroed(512, 64);
    assert_eq!((buf.as_ptr() as usize) % 64, 0);
    let ring = SpscRing::with_capacity(4);
    assert!(ring.try_push(42u32).is_ok());
    assert_eq!(ring.try_pop(), Some(42));
}
