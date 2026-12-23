use std::sync::Arc;

use metatron_backup::BackupChunkConfig;
use metatron_core::{
    BitOpKind, CoreClock, JobPriority, MetatronError, NamespaceMode, NamespaceSpec, NsId,
    decode_fencing_epoch,
};
use metatron_engine::{BitMaskParams, CoreShard, QEnqueueReq, WriteOpts};
use metatron_mem::MemoryPressureMonitor;
use metatron_observability::{CoreMetricsShard, NoopProbe};

use crate::{PrimaryShardRepl, ReplFenceMsg, ReplPlan, ReplicaShardRepl, build_durable_snapshot};

fn make_shard(start_ms: u64) -> CoreShard {
    let pressure = Arc::new(MemoryPressureMonitor::default());
    let metrics = Arc::new(CoreMetricsShard::new());
    CoreShard::new_with_clock(
        0,
        16 * 1024 * 1024,
        CoreClock::new_manual(start_ms),
        None,
        pressure,
        metrics,
    )
}

#[test]
fn durable_only_snapshot_partial_resync_semisync_and_fencing() {
    let mut primary = make_shard(1_000);
    primary.set_fencing_epoch(1);
    primary.set_wal_capture(true);

    let ns_cache = NsId(1);
    let ns_durable = NsId(2);
    primary
        .register_namespace(NamespaceSpec {
            ns_id: ns_cache,
            name: "cache".into(),
            mode: NamespaceMode::Ephemeral,
            ram_limit_bytes: 4 * 1024 * 1024,
            default_ttl_ms: 60_000,
        })
        .unwrap();
    primary
        .register_namespace(NamespaceSpec {
            ns_id: ns_durable,
            name: "queues".into(),
            mode: NamespaceMode::Durable,
            ram_limit_bytes: 4 * 1024 * 1024,
            default_ttl_ms: 60_000,
        })
        .unwrap();

    let mut p = NoopProbe;
    primary
        .set(
            ns_cache,
            b"ephemeral_key",
            b"never_replicated",
            60_000,
            false,
            &mut p,
        )
        .unwrap();
    primary
        .set(ns_durable, b"state:1", b"v1", 60_000, true, &mut p)
        .unwrap();
    primary
        .bit_mask(
            ns_durable,
            b"flags",
            BitMaskParams {
                byte_offset: 0,
                op: BitOpKind::Or,
                mask: &[0x5A, 0x0F],
                opts: WriteOpts {
                    ttl_ms: 60_000,
                    pinned: true,
                },
            },
            &mut p,
        )
        .unwrap();
    let old_lease = primary
        .lease_acquire(ns_durable, b"lock:a", b"w1", 30_000, &mut p)
        .unwrap();
    assert_eq!(decode_fencing_epoch(old_lease.fencing_token), 1);

    let mut prim_repl = PrimaryShardRepl::new(0, 1, 64 * 1024);
    for rec in primary.drain_captured_wal() {
        prim_repl.record_wal(rec).unwrap();
    }

    let mut replica = make_shard(1_000);
    let mut rep_repl = ReplicaShardRepl::new(2, 0);

    let hello = rep_repl.build_hello(1);
    let plan = prim_repl.handle_hello(&hello, 128).unwrap();
    let ReplPlan::NeedFullSnapshot { snapshot_lsn } = plan else {
        panic!("expected full snapshot for fresh replica");
    };

    let cfg = BackupChunkConfig {
        chunk_size_bytes: 1024,
        chunk_timeout_ms: 5_000,
        zstd_level: 1,
    };
    let chunks =
        build_durable_snapshot(&primary, prim_repl.term_epoch(), snapshot_lsn, None, &cfg).unwrap();
    let mut last_ack = None;
    for chunk in &chunks {
        if let Some(ack) = rep_repl.apply_snapshot_chunk(&mut replica, chunk).unwrap() {
            last_ack = Some(ack);
        }
    }
    let ack = last_ack.expect("expected final snapshot ack");
    prim_repl.handle_ack(ack).unwrap();
    assert!(prim_repl.is_semisync_satisfied(snapshot_lsn, 1));

    assert!(replica.get_namespace(ns_cache).is_none());
    assert_eq!(
        replica.get(ns_durable, b"state:1", &mut p).unwrap(),
        Some(b"v1".to_vec())
    );
    assert_eq!(
        replica
            .bit_count(ns_durable, b"flags", 0, -1, &mut p)
            .unwrap(),
        8
    );

    let enq = primary
        .q_enqueue(
            QEnqueueReq {
                ns_id: ns_durable,
                queue: "jobs",
                dedup_key: Some(b"dk-1"),
                priority: JobPriority::High,
                delay_ms: 0,
                max_retries: 2,
                payload: b"run-agent",
            },
            &mut p,
        )
        .unwrap();
    for rec in primary.drain_captured_wal() {
        prim_repl.record_wal(rec).unwrap();
    }
    let delta_lsn = prim_repl.latest_lsn();
    assert!(!prim_repl.is_semisync_satisfied(delta_lsn, 1));

    let ReplPlan::SendDelta(batch) = prim_repl.poll_delta(2, 128).unwrap() else {
        panic!("expected incremental delta");
    };
    let ack2 = rep_repl.apply_append_batch(&mut replica, &batch).unwrap();
    prim_repl.handle_ack(ack2).unwrap();
    assert!(prim_repl.is_semisync_satisfied(delta_lsn, 1));

    assert!(prim_repl.fence(ReplFenceMsg {
        new_epoch: 2,
        new_primary_node_id: 2,
    }));
    assert!(matches!(
        prim_repl.ensure_writable(),
        Err(MetatronError::NotLeader { .. })
    ));

    let mut promoted_repl = PrimaryShardRepl::new(0, 2, 64 * 1024);
    promoted_repl.promote(2, &mut replica).unwrap();
    let leased = replica
        .q_lease_job(ns_durable, "jobs", 10_000, &mut p)
        .unwrap()
        .unwrap();
    assert_eq!(leased.job_id, enq.job_id);
    assert_eq!(decode_fencing_epoch(leased.fencing_token), 2);
    assert!(leased.fencing_token > old_lease.fencing_token);
}
