use std::io::Cursor;

use metatron_core::{
    FLAG_ANALYZE, FLAG_CHUNK_ABORT, FLAG_CHUNK_END, FLAG_CHUNK_MORE, FLAG_CRC32C, FLAG_ZSTD, JobId,
    JobPriority, MTR1_HEADER_LEN, MTR1_MAGIC, MTR1_MAX_FRAME_LEN, MTR1_VERSION, MetatronError,
    MtrOp, NamespaceMode, NamespaceSpec, NsId, PermMask, ReplicationMode,
};

use crate::{
    AuthReq, AuthResp, BackupRunReq, BitCountReq, BitCountResp, BitGetReq, BitMaskReq, BitMaskResp,
    BitOpReq, BitOpResp, BitPosReq, BitPosResp, BitSetReq, BoolResp, CasReq, CasResp, ChunkStatus,
    ChunkStreamState, ClusterDurableGroupStatus, ClusterJoinReq, ClusterLeaveReq,
    ClusterNodeEndpoint, ClusterNodeStatus, ClusterPromoteReq, ClusterSlotsResp, ClusterStatusResp,
    CtlFrame, CtlOp, DurablePartitionRoute, ErrResp, HDelReq, HGetReq, HSetReq, IncrReq, IncrResp,
    KeyReq, LeaseAcquireReq, LeaseReleaseReq, LeaseRenewReq, LeaseResp, MCTL_HEADER_LEN, MGetReq,
    MGetResp, MSetReq, MtrFrame, MtrHeader, NsCreateReq, NsDropReq, NsListResp, NsStatsResp,
    QAckReq, QAckResp, QDlqItem, QDlqPeekReq, QDlqPeekResp, QDlqRequeueReq, QEnqueueReq,
    QEnqueueResp, QLeaseJobReq, QLeaseJobResp, QNackReq, QStatsReq, QStatsResp, RateLimitReq,
    RateLimitResp, ReplGroupStatus, ReplStatusResp, RestoreRunReq, SetReq, TouchReq, TtlResp,
    UserGrantReq, UserRevokeReq, ValueResp, WirePayload, ZAddReq, ZRangeReq, ZRangeResp, ZRemReq,
    encode_ctl_frame, encode_frame, read_ctl_frame, read_ctl_frame_bytes, read_frame,
    read_frame_bytes, write_ctl_frame, write_frame,
};

fn assert_roundtrip<T>(val: &T)
where
    T: WirePayload + PartialEq + std::fmt::Debug,
{
    let bytes = val.encode().unwrap();
    let decoded = T::decode(&bytes).unwrap();
    assert_eq!(&decoded, val);

    let mut with_trailing = bytes.clone();
    with_trailing.push(0xAA);
    assert!(matches!(
        T::decode(&with_trailing),
        Err(MetatronError::Protocol(_))
    ));
}

#[test]
fn frame_roundtrip() {
    let payload = vec![b'A'; 4096];
    let frame = MtrFrame::new(
        MtrOp::Set,
        FLAG_ZSTD | FLAG_CRC32C | FLAG_ANALYZE,
        7,
        2,
        payload,
    );

    let mut wire = Vec::new();
    write_frame(&mut wire, &frame).unwrap();
    assert!(wire.len() < MTR1_HEADER_LEN + 4096);
    assert_eq!(&wire[..4], &MTR1_MAGIC);

    assert!(
        read_frame_bytes(&wire[..MTR1_HEADER_LEN - 1])
            .unwrap()
            .is_none()
    );
    assert!(read_frame_bytes(&wire[..wire.len() - 1]).unwrap().is_none());
    let (decoded_buf, consumed) = read_frame_bytes(&wire).unwrap().unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded_buf.header.opcode, MtrOp::Set);
    assert_eq!(decoded_buf.header.req_id, 7);
    assert_eq!(decoded_buf.header.ns_id, 2);
    assert_eq!(decoded_buf.payload, frame.payload);

    let mut cur = Cursor::new(wire.clone());
    let decoded_io = read_frame(&mut cur).unwrap().unwrap();
    assert_eq!(decoded_io.payload, frame.payload);
    assert!(read_frame(&mut cur).unwrap().is_none());

    let empty_zstd = MtrFrame::new(MtrOp::Ping, FLAG_ZSTD | FLAG_CRC32C, 1, 0, Vec::new());
    let enc_empty = encode_frame(&empty_zstd).unwrap();
    let (dec_empty, _) = read_frame_bytes(&enc_empty).unwrap().unwrap();
    assert!(dec_empty.payload.is_empty());

    let mut corrupted = wire.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xFF;
    assert!(matches!(
        read_frame_bytes(&corrupted),
        Err(MetatronError::CorruptData(_))
    ));

    let mut oversized_hdr = MtrHeader {
        magic: MTR1_MAGIC,
        version: MTR1_VERSION,
        opcode: MtrOp::Set,
        flags: 0,
        req_id: 1,
        ns_id: 0,
        payload_len: (MTR1_MAX_FRAME_LEN as u32) + 1,
        crc32c: 0,
        chunk_seq: 0,
    }
    .encode();
    assert!(matches!(
        MtrHeader::decode(&oversized_hdr),
        Err(MetatronError::Protocol(_))
    ));
    oversized_hdr[0] = b'X';
    assert!(matches!(
        MtrHeader::decode(&oversized_hdr),
        Err(MetatronError::Protocol(_))
    ));

    let bomb_raw = vec![0u8; MTR1_MAX_FRAME_LEN + 64];
    let bomb_zstd = zstd::bulk::compress(&bomb_raw, 3).unwrap();
    assert!(bomb_zstd.len() < MTR1_MAX_FRAME_LEN);
    let bomb_hdr = MtrHeader {
        magic: MTR1_MAGIC,
        version: MTR1_VERSION,
        opcode: MtrOp::Set,
        flags: FLAG_ZSTD,
        req_id: 9,
        ns_id: 1,
        payload_len: bomb_zstd.len() as u32,
        crc32c: 0,
        chunk_seq: 0,
    };
    let mut bomb_wire = Vec::with_capacity(MTR1_HEADER_LEN + bomb_zstd.len());
    bomb_wire.extend_from_slice(&bomb_hdr.encode());
    bomb_wire.extend_from_slice(&bomb_zstd);
    assert!(matches!(
        read_frame_bytes(&bomb_wire),
        Err(MetatronError::Protocol(_))
    ));
}

#[test]
fn chunk_stream() {
    let mut st = ChunkStreamState::new();
    let base = |flags: u32, seq: u32| MtrHeader {
        magic: MTR1_MAGIC,
        version: MTR1_VERSION,
        opcode: MtrOp::Get,
        flags,
        req_id: 1,
        ns_id: 1,
        payload_len: 0,
        crc32c: 0,
        chunk_seq: seq,
    };

    assert_eq!(st.advance(&base(0, 0)).unwrap(), ChunkStatus::Single);
    assert!(st.is_finished());
    assert!(st.advance(&base(0, 0)).is_err());

    st.reset();
    assert!(st.advance(&base(0, 1)).is_err());
    assert!(
        st.advance(&base(FLAG_CHUNK_MORE | FLAG_CHUNK_END, 0))
            .is_err()
    );

    assert_eq!(
        st.advance(&base(FLAG_CHUNK_MORE, 0)).unwrap(),
        ChunkStatus::More
    );
    assert!(st.advance(&base(FLAG_CHUNK_MORE, 0)).is_err());
    assert!(st.advance(&base(0, 1)).is_err());
    assert_eq!(
        st.advance(&base(FLAG_CHUNK_MORE, 1)).unwrap(),
        ChunkStatus::More
    );
    assert_eq!(
        st.advance(&base(FLAG_CHUNK_END, 2)).unwrap(),
        ChunkStatus::End
    );
    assert!(st.is_finished());

    st.reset();
    assert_eq!(
        st.advance(&base(FLAG_CHUNK_MORE, 0)).unwrap(),
        ChunkStatus::More
    );
    assert_eq!(
        st.advance(&base(FLAG_CHUNK_ABORT, 1)).unwrap(),
        ChunkStatus::Aborted
    );
    assert!(st.is_finished());
}

#[test]
fn payload_roundtrip() {
    let spec = NamespaceSpec {
        ns_id: NsId(3),
        name: "tenant-a".into(),
        mode: NamespaceMode::Durable,
        ram_limit_bytes: 128 * 1024 * 1024,
        default_ttl_ms: 60_000,
    };
    let stats = NsStatsResp {
        spec: spec.clone(),
        used_bytes: 1024,
        key_count: 17,
        queue_count: 2,
        cache_admit: true,
        sys_ram_pct: 42,
    };

    assert_roundtrip(&AuthReq {
        username: "admin".into(),
        password: "secret".into(),
    });
    assert_roundtrip(&AuthResp {
        ns_id: NsId(0),
        perms: PermMask::ALL,
    });
    assert_roundtrip(&ErrResp::from_error(&MetatronError::NotFound("k".into())));
    assert_roundtrip(&NsCreateReq::standalone(spec.clone()));
    assert_roundtrip(&NsCreateReq {
        spec: spec.clone(),
        replication_mode: ReplicationMode::SemiSync,
        replication_factor: 2,
        durable_partitions: 3,
    });
    assert_roundtrip(&ClusterStatusResp {
        cluster_enabled: true,
        node_id: 1,
        raft_role: "Leader".into(),
        raft_term: 4,
        leader_id: Some(1),
        topology_epoch: 7,
        nodes: vec![ClusterNodeStatus {
            node_id: 1,
            client_addr: "127.0.0.1:7420".into(),
            peer_addr: "127.0.0.1:7520".into(),
            core_count: 4,
            alive: true,
        }],
        durable_groups: vec![ClusterDurableGroupStatus {
            ns_id: NsId(3),
            partition_id: 1,
            term_epoch: 2,
            primary_node: 1,
            replica_nodes: vec![2],
            replication_mode: ReplicationMode::SemiSync,
            replication_factor: 2,
        }],
    });
    assert_roundtrip(&ClusterSlotsResp {
        topology_epoch: 7,
        slot_owners: vec![1, 2, 3, 1],
        nodes: vec![ClusterNodeEndpoint {
            node_id: 1,
            client_addr: "127.0.0.1:7420".into(),
            alive: true,
        }],
        durable_routes: vec![DurablePartitionRoute {
            ns_id: NsId(3),
            partition_id: 0,
            total_partitions: 3,
            primary_node: 1,
            replica_nodes: vec![2],
        }],
    });
    assert_roundtrip(&ClusterJoinReq {
        node_id: 4,
        client_addr: "10.0.0.4:7420".into(),
        peer_addr: "10.0.0.4:7520".into(),
        core_count: 8,
    });
    assert_roundtrip(&ClusterLeaveReq { node_id: 4 });
    assert_roundtrip(&ClusterPromoteReq {
        ns_id: NsId(3),
        partition_id: 1,
        new_primary: 2,
        min_epoch: 5,
    });
    assert_roundtrip(&ReplStatusResp {
        node_id: 1,
        groups: vec![ReplGroupStatus {
            ns_id: NsId(3),
            partition_id: 1,
            term_epoch: 2,
            role: "Primary".into(),
            primary_node: 1,
            local_lsn: 42,
            peer_lsns: vec![(2, 42)],
        }],
    });
    assert_roundtrip(&NsDropReq { ns_id: NsId(3) });
    assert_roundtrip(&stats);
    assert_roundtrip(&NsListResp {
        namespaces: vec![stats],
    });
    assert_roundtrip(&UserGrantReq {
        username: "worker".into(),
        password: Some("pw".into()),
        ns_id: NsId(3),
        perms: PermMask::QUEUE.union(PermMask::READ),
    });
    assert_roundtrip(&UserRevokeReq {
        username: "worker".into(),
        ns_id: NsId(3),
    });
    assert_roundtrip(&BackupRunReq {
        name: "nightly".into(),
        target: "s3://bucket/snap".into(),
        ns_id: Some(NsId(3)),
    });
    assert_roundtrip(&RestoreRunReq {
        source: "/var/lib/metatron/snap.bin".into(),
        ns_id: None,
    });

    let set_req = SetReq {
        key: b"k1".to_vec(),
        value: b"v1".to_vec(),
        ttl_ms: 5_000,
        pinned: true,
    };
    assert_roundtrip(&KeyReq {
        key: b"k1".to_vec(),
    });
    assert_roundtrip(&set_req);
    assert_roundtrip(&ValueResp {
        value: Some(b"v1".to_vec()),
        analyze_bytes: Some(b"plan".to_vec()),
    });
    assert_roundtrip(&MGetReq {
        keys: vec![b"a".to_vec(), b"b".to_vec()],
    });
    assert_roundtrip(&MGetResp {
        values: vec![Some(b"1".to_vec()), None],
        analyze_bytes: None,
    });
    assert_roundtrip(&MSetReq {
        items: vec![set_req],
    });
    assert_roundtrip(&CasReq {
        key: b"k".to_vec(),
        expected: Some(b"old".to_vec()),
        new_value: b"new".to_vec(),
        ttl_ms: 1000,
    });
    assert_roundtrip(&CasResp {
        swapped: true,
        analyze_bytes: None,
    });
    assert_roundtrip(&IncrReq {
        key: b"ctr".to_vec(),
        delta: -5,
        ttl_ms: 0,
    });
    assert_roundtrip(&IncrResp {
        value: 42,
        analyze_bytes: None,
    });
    assert_roundtrip(&TtlResp { ttl_ms: -1 });
    assert_roundtrip(&TouchReq {
        key: b"k".to_vec(),
        ttl_ms: 9_000,
    });
    assert_roundtrip(&BoolResp {
        ok: true,
        analyze_bytes: None,
    });

    assert_roundtrip(&RateLimitReq {
        key: b"rl:ip".to_vec(),
        limit: 100,
        window_ms: 60_000,
        cost: 2,
    });
    assert_roundtrip(&RateLimitResp {
        allowed: false,
        remaining: 0,
        retry_after_ms: 250,
        analyze_bytes: None,
    });
    assert_roundtrip(&LeaseAcquireReq {
        key: b"lock:1".to_vec(),
        owner: b"node-a".to_vec(),
        ttl_ms: 30_000,
    });
    assert_roundtrip(&LeaseRenewReq {
        key: b"lock:1".to_vec(),
        owner: b"node-a".to_vec(),
        fencing_token: 99,
        ttl_ms: 30_000,
    });
    assert_roundtrip(&LeaseReleaseReq {
        key: b"lock:1".to_vec(),
        owner: b"node-a".to_vec(),
        fencing_token: 99,
    });
    assert_roundtrip(&LeaseResp {
        acquired: true,
        fencing_token: 99,
        analyze_bytes: None,
    });
    assert_roundtrip(&HGetReq {
        key: b"h".to_vec(),
        field: b"f".to_vec(),
    });
    assert_roundtrip(&HSetReq {
        key: b"h".to_vec(),
        field: b"f".to_vec(),
        value: b"v".to_vec(),
        ttl_ms: 0,
    });
    assert_roundtrip(&HDelReq {
        key: b"h".to_vec(),
        field: b"f".to_vec(),
    });
    assert_roundtrip(&ZAddReq {
        key: b"z".to_vec(),
        score: 3.25,
        member: b"m1".to_vec(),
        ttl_ms: 10_000,
    });
    assert_roundtrip(&ZRangeReq {
        key: b"z".to_vec(),
        start: 0,
        stop: -1,
    });
    assert_roundtrip(&ZRemReq {
        key: b"z".to_vec(),
        member: b"m1".to_vec(),
    });
    assert_roundtrip(&ZRangeResp {
        items: vec![(b"m1".to_vec(), -1.5), (b"m2".to_vec(), 2.5)],
        analyze_bytes: None,
    });
    assert_roundtrip(&BitSetReq {
        key: b"bm:1".to_vec(),
        bit_offset: 1024,
        value: true,
        ttl_ms: 30_000,
        pinned: true,
    });
    assert_roundtrip(&BitGetReq {
        key: b"bm:1".to_vec(),
        bit_offset: 1024,
    });
    assert_roundtrip(&BitCountReq {
        key: b"bm:1".to_vec(),
        start_byte: 0,
        end_byte: -1,
    });
    assert_roundtrip(&BitCountResp {
        count: 42,
        analyze_bytes: Some(vec![1, 2, 3]),
    });
    assert_roundtrip(&BitPosReq {
        key: b"bm:1".to_vec(),
        bit: true,
        start_byte: 0,
        end_byte: -1,
    });
    assert_roundtrip(&BitPosResp {
        pos: 1024,
        analyze_bytes: None,
    });
    assert_roundtrip(&BitMaskReq {
        key: b"flags".to_vec(),
        byte_offset: 4,
        op: metatron_core::BitOpKind::AndNot,
        mask: vec![0x0F, 0xF0],
        ttl_ms: 60_000,
        pinned: false,
    });
    assert_roundtrip(&BitMaskResp {
        previous: vec![0xFF, 0xFF],
        current: vec![0xF0, 0x0F],
        popcount: 8,
        analyze_bytes: None,
    });
    assert_roundtrip(&BitOpReq {
        op: metatron_core::BitOpKind::And,
        dst_key: b"dau:both".to_vec(),
        src_keys: vec![b"dau:d1".to_vec(), b"dau:d2".to_vec()],
        ttl_ms: 60_000,
        pinned: false,
    });
    assert_roundtrip(&BitOpResp {
        byte_len: 128,
        popcount: 19,
        analyze_bytes: None,
    });

    assert_roundtrip(&QEnqueueReq {
        queue: "jobs".into(),
        dedup_key: Some(b"dedup-1".to_vec()),
        priority: JobPriority::High,
        delay_ms: 500,
        max_retries: 5,
        payload: b"work".to_vec(),
    });
    assert_roundtrip(&QEnqueueResp {
        job_id: JobId(77),
        dedup_cache_hit: true,
        cached_result: Some(b"done".to_vec()),
        analyze_bytes: None,
    });
    assert_roundtrip(&QLeaseJobReq {
        queue: "jobs".into(),
        visibility_ms: 15_000,
    });
    assert_roundtrip(&QLeaseJobResp {
        job_id: Some(JobId(77)),
        fencing_token: 12,
        attempts: 1,
        dedup_key: Some(b"dedup-1".to_vec()),
        payload: b"work".to_vec(),
        analyze_bytes: None,
    });
    assert_roundtrip(&QAckReq {
        queue: "jobs".into(),
        job_id: JobId(77),
        fencing_token: 12,
        result: Some(b"res".to_vec()),
        result_ttl_ms: 60_000,
    });
    assert_roundtrip(&QAckResp {
        ok: true,
        cache_skipped_pressure: true,
        analyze_bytes: None,
    });
    assert_roundtrip(&QNackReq {
        queue: "jobs".into(),
        job_id: JobId(77),
        fencing_token: 12,
        requeue_delay_ms: 1_000,
    });
    assert_roundtrip(&QDlqPeekReq {
        queue: "jobs".into(),
        limit: 50,
    });
    assert_roundtrip(&QDlqPeekResp {
        items: vec![QDlqItem {
            job_id: JobId(88),
            attempts: 5,
            payload: b"failed".to_vec(),
        }],
    });
    assert_roundtrip(&QDlqRequeueReq {
        queue: "jobs".into(),
        job_id: JobId(88),
    });
    assert_roundtrip(&QStatsReq {
        queue: "jobs".into(),
    });
    assert_roundtrip(&QStatsResp {
        ready_high: 1,
        ready_normal: 2,
        ready_low: 3,
        delayed: 4,
        inflight: 5,
        dlq: 6,
        queue_ram_used: 4096,
        queue_ram_limit: 65536,
    });

    let huge_count = 0xFFFF_FFFFu32.to_le_bytes();
    assert!(matches!(
        MGetReq::decode(&huge_count),
        Err(MetatronError::Protocol(_))
    ));
    assert!(matches!(
        KeyReq::decode(&huge_count),
        Err(MetatronError::Protocol(_))
    ));
    assert!(matches!(
        BoolResp::decode(&[2, 0]),
        Err(MetatronError::Protocol(_))
    ));
}

#[test]
fn ctl_roundtrip() {
    for op in [
        CtlOp::Status,
        CtlOp::NsList,
        CtlOp::SlowLog,
        CtlOp::Backup,
        CtlOp::Restore,
        CtlOp::Shutdown,
    ] {
        let req = CtlFrame::request(op, b"ctl-payload".to_vec());
        let mut wire = Vec::new();
        write_ctl_frame(&mut wire, &req).unwrap();
        assert_eq!(wire.len(), MCTL_HEADER_LEN + 11);

        assert!(
            read_ctl_frame_bytes(&wire[..MCTL_HEADER_LEN - 1])
                .unwrap()
                .is_none()
        );
        let (dec_buf, consumed) = read_ctl_frame_bytes(&wire).unwrap().unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(dec_buf.header.op, op);
        assert_eq!(dec_buf.payload, b"ctl-payload");

        let mut cur = Cursor::new(wire);
        let dec_io = read_ctl_frame(&mut cur).unwrap().unwrap();
        assert_eq!(dec_io.header.op, op);
        assert!(read_ctl_frame(&mut cur).unwrap().is_none());
    }

    let mut bad =
        encode_ctl_frame(&CtlFrame::response(CtlOp::Status, 200, b"ok".to_vec())).unwrap();
    let idx = bad.len() - 1;
    bad[idx] ^= 0x01;
    assert!(matches!(
        read_ctl_frame_bytes(&bad),
        Err(MetatronError::CorruptData(_))
    ));
}
