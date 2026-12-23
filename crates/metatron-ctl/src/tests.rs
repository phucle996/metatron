use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::thread;

use metatron_core::{
    FLAG_ANALYZE, FLAG_CHUNK_END, FLAG_CHUNK_MORE, FLAG_CRC32C, FLAG_PERF, JobId, JobPriority,
    MTR1_MAGIC, MTR1_VERSION, MetatronError, MtrOp, NamespaceMode, NsId, PermMask,
};
use metatron_observability::{AnalyzeReport, PmuMode, SlowQueryEntry};
use metatron_wire::{
    AuthReq, AuthResp, BackupRunReq, BitCountReq, BitGetReq, BitMaskReq, BitOpReq, BitPosReq,
    BitSetReq, CasReq, ChunkStatus, ChunkStreamState, CtlFrame, CtlOp, ErrResp, HDelReq, HGetReq,
    HSetReq, IncrReq, KeyReq, LeaseAcquireReq, LeaseReleaseReq, LeaseRenewReq, MtrFrame, MtrHeader,
    NsCreateReq, NsDropReq, QAckReq, QDlqPeekReq, QDlqRequeueReq, QEnqueueReq, QLeaseJobReq,
    QNackReq, QStatsReq, RateLimitReq, RestoreRunReq, SetReq, TouchReq, UserGrantReq,
    UserRevokeReq, ValueResp, WirePayload, ZAddReq, ZRangeReq, ZRemReq, read_ctl_frame, read_frame,
    write_ctl_frame, write_frame,
};

use crate::client::{CtlClient, MtrClient};
use crate::cmd::{
    Command, DEFAULT_ADDR, DEFAULT_DLQ_LIMIT, DEFAULT_MAX_RETRIES, DEFAULT_USER,
    DEFAULT_VISIBILITY_MS, WireRequest, format_ctl_response, format_mtr_response, parse_args,
};

#[test]
fn parse_global_flags() {
    let cli = parse_args([
        "--addr",
        "10.0.0.2:9000",
        "--uds",
        "/tmp/m.sock",
        "--ns",
        "7",
        "--user",
        "ops",
        "--password",
        "s3cr3t",
        "--analyze",
        "--perf",
        "ping",
    ])
    .unwrap();

    assert_eq!(cli.addr, "10.0.0.2:9000");
    assert_eq!(cli.uds.as_deref(), Some("/tmp/m.sock"));
    assert_eq!(cli.ns, 7);
    assert_eq!(cli.user, "ops");
    assert_eq!(cli.password.as_deref(), Some("s3cr3t"));
    assert!(cli.analyze);
    assert!(cli.perf);
    assert_eq!(cli.request_flags(), FLAG_ANALYZE | FLAG_PERF);
    assert_eq!(cli.command, Command::Ping);

    let defaults = parse_args(["ping"]).unwrap();
    assert_eq!(defaults.addr, DEFAULT_ADDR);
    assert_eq!(defaults.uds, None);
    assert_eq!(defaults.ns, 0);
    assert_eq!(defaults.user, DEFAULT_USER);
    assert_eq!(defaults.password, None);
    assert_eq!(defaults.request_flags(), 0);
}

#[test]
fn parse_and_compile_admin_commands() {
    let status = parse_args(["status"]).unwrap();
    assert_eq!(
        status.compile().unwrap(),
        WireRequest::Ctl {
            op: CtlOp::Status,
            payload: Vec::new(),
        }
    );

    let slow_tcp = parse_args(["slowlog"]).unwrap();
    assert_eq!(
        slow_tcp.compile().unwrap(),
        WireRequest::Mtr {
            op: MtrOp::SlowLog,
            flags: 0,
            payload: Vec::new(),
        }
    );
    let slow_uds = parse_args(["--uds", "/tmp/ctl.sock", "slowlog"]).unwrap();
    assert_eq!(
        slow_uds.compile().unwrap(),
        WireRequest::Ctl {
            op: CtlOp::SlowLog,
            payload: Vec::new(),
        }
    );

    let ns_create = parse_args([
        "ns",
        "create",
        "4",
        "orders",
        "--mode",
        "durable",
        "--ram-mb",
        "128",
        "--default-ttl-ms",
        "60000",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = ns_create.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::NsCreate);
    let decoded = NsCreateReq::decode(&payload).unwrap();
    assert_eq!(decoded.spec.ns_id, NsId(4));
    assert_eq!(decoded.spec.name, "orders");
    assert_eq!(decoded.spec.mode, NamespaceMode::Durable);
    assert_eq!(decoded.spec.ram_limit_bytes, 128 * 1024 * 1024);
    assert_eq!(decoded.spec.default_ttl_ms, 60_000);

    let ns_drop = parse_args(["ns", "drop", "4"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = ns_drop.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::NsDrop);
    assert_eq!(NsDropReq::decode(&payload).unwrap().ns_id, NsId(4));

    assert_eq!(
        parse_args(["ns", "list"]).unwrap().compile().unwrap(),
        WireRequest::Mtr {
            op: MtrOp::NsList,
            flags: 0,
            payload: Vec::new(),
        }
    );
    assert_eq!(
        parse_args(["ns", "stats"]).unwrap().compile().unwrap(),
        WireRequest::Mtr {
            op: MtrOp::NsStats,
            flags: 0,
            payload: Vec::new(),
        }
    );

    let grant = parse_args([
        "--ns",
        "0",
        "--password",
        "rootpw",
        "user",
        "grant",
        "worker",
        "--ns",
        "4",
        "--perms",
        "READ,WRITE,QUEUE",
        "--password",
        "wpass",
    ])
    .unwrap();
    assert_eq!(grant.ns, 0);
    assert_eq!(grant.password.as_deref(), Some("rootpw"));
    let WireRequest::Mtr { op, payload, .. } = grant.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::UserGrant);
    let g = UserGrantReq::decode(&payload).unwrap();
    assert_eq!(g.username, "worker");
    assert_eq!(g.password.as_deref(), Some("wpass"));
    assert_eq!(g.ns_id, NsId(4));
    assert_eq!(
        g.perms,
        PermMask::READ.union(PermMask::WRITE).union(PermMask::QUEUE)
    );

    let revoke = parse_args(["user", "revoke", "worker", "--ns", "4"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = revoke.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::UserRevoke);
    let r = UserRevokeReq::decode(&payload).unwrap();
    assert_eq!(r.username, "worker");
    assert_eq!(r.ns_id, NsId(4));

    let bkp = parse_args(["backup", "run", "nightly", "s3://b/k", "--ns", "4"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = bkp.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::BackupRun);
    let b = BackupRunReq::decode(&payload).unwrap();
    assert_eq!(b.name, "nightly");
    assert_eq!(b.target, "s3://b/k");
    assert_eq!(b.ns_id, Some(NsId(4)));

    let restore = parse_args(["backup", "restore", "/tmp/snap.bin"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = restore.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::RestoreRun);
    let rs = RestoreRunReq::decode(&payload).unwrap();
    assert_eq!(rs.source, "/tmp/snap.bin");
    assert_eq!(rs.ns_id, None);
}

#[test]
fn parse_and_compile_data_and_queue_commands() {
    let get = parse_args(["kv", "get", "k1", "--analyze"]).unwrap();
    let WireRequest::Mtr { op, flags, payload } = get.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::Get);
    assert_eq!(flags, FLAG_ANALYZE);
    assert_eq!(KeyReq::decode(&payload).unwrap().key, b"k1");

    let set = parse_args(["kv", "set", "k1", "v1", "--ttl-ms", "5000", "--pinned"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = set.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::Set);
    let s = SetReq::decode(&payload).unwrap();
    assert_eq!(s.key, b"k1");
    assert_eq!(s.value, b"v1");
    assert_eq!(s.ttl_ms, 5000);
    assert!(s.pinned);

    let cas = parse_args([
        "kv",
        "cas",
        "k1",
        "v2",
        "--expected",
        "v1",
        "--ttl-ms",
        "1000",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = cas.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::Cas);
    let c = CasReq::decode(&payload).unwrap();
    assert_eq!(c.expected.as_deref(), Some(b"v1".as_slice()));
    assert_eq!(c.new_value, b"v2");
    assert_eq!(c.ttl_ms, 1000);

    let incr = parse_args(["kv", "incr", "ctr", "-5", "--ttl-ms", "200"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = incr.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::Incr);
    let inc = IncrReq::decode(&payload).unwrap();
    assert_eq!(inc.delta, -5);
    assert_eq!(inc.ttl_ms, 200);

    let touch = parse_args(["kv", "touch", "k1", "9000"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = touch.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::Touch);
    assert_eq!(TouchReq::decode(&payload).unwrap().ttl_ms, 9000);

    let rl = parse_args([
        "rl",
        "check",
        "ip:1",
        "--limit",
        "100",
        "--window-ms",
        "60000",
        "--cost",
        "3",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = rl.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::RateLimit);
    let rl_req = RateLimitReq::decode(&payload).unwrap();
    assert_eq!(rl_req.limit, 100);
    assert_eq!(rl_req.window_ms, 60_000);
    assert_eq!(rl_req.cost, 3);

    let acq = parse_args(["lease", "acquire", "lk", "n1", "5000"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = acq.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::LeaseAcquire);
    assert_eq!(LeaseAcquireReq::decode(&payload).unwrap().ttl_ms, 5000);

    let ren = parse_args(["lease", "renew", "lk", "n1", "42", "5000"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = ren.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::LeaseRenew);
    assert_eq!(LeaseRenewReq::decode(&payload).unwrap().fencing_token, 42);

    let rel = parse_args(["lease", "release", "lk", "n1", "42"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = rel.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::LeaseRelease);
    assert_eq!(LeaseReleaseReq::decode(&payload).unwrap().fencing_token, 42);

    let hset = parse_args(["hash", "set", "hk", "f1", "v1", "--ttl-ms", "100"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = hset.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::HSet);
    assert_eq!(HSetReq::decode(&payload).unwrap().ttl_ms, 100);

    let hget = parse_args(["hash", "get", "hk", "f1"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = hget.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::HGet);
    assert_eq!(HGetReq::decode(&payload).unwrap().field, b"f1");

    let hdel = parse_args(["hash", "del", "hk", "f1"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = hdel.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::HDel);
    assert_eq!(HDelReq::decode(&payload).unwrap().field, b"f1");

    let zadd = parse_args(["zset", "add", "zk", "-2.5", "m1", "--ttl-ms", "300"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = zadd.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::ZAdd);
    let za = ZAddReq::decode(&payload).unwrap();
    assert_eq!(za.score, -2.5);
    assert_eq!(za.member, b"m1");

    let zrange = parse_args(["zset", "range", "zk", "0", "-1"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = zrange.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::ZRange);
    let zr = ZRangeReq::decode(&payload).unwrap();
    assert_eq!((zr.start, zr.stop), (0, -1));

    let zrem = parse_args(["zset", "rem", "zk", "m1"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = zrem.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::ZRem);
    assert_eq!(ZRemReq::decode(&payload).unwrap().member, b"m1");

    let bset = parse_args([
        "bit", "set", "bm:1", "42", "1", "--ttl-ms", "5000", "--pinned",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = bset.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::BitSet);
    let bs = BitSetReq::decode(&payload).unwrap();
    assert_eq!(bs.bit_offset, 42);
    assert!(bs.value && bs.pinned && bs.ttl_ms == 5000);

    let bget = parse_args(["bit", "get", "bm:1", "42"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = bget.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::BitGet);
    assert_eq!(BitGetReq::decode(&payload).unwrap().bit_offset, 42);

    let bcnt = parse_args(["bit", "count", "bm:1", "--start", "0", "--end", "7"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = bcnt.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::BitCount);
    let bc = BitCountReq::decode(&payload).unwrap();
    assert_eq!((bc.start_byte, bc.end_byte), (0, 7));

    let bpos = parse_args(["bit", "pos", "bm:1", "1"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = bpos.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::BitPos);
    let bp = BitPosReq::decode(&payload).unwrap();
    assert!(bp.bit && bp.start_byte == 0 && bp.end_byte == -1);

    let bmask = parse_args([
        "bit", "mask", "flags:1", "or", "0x05ff", "--offset", "2", "--pinned",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = bmask.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::BitMask);
    let bm = BitMaskReq::decode(&payload).unwrap();
    assert_eq!(bm.op, metatron_core::BitOpKind::Or);
    assert_eq!(bm.byte_offset, 2);
    assert_eq!(bm.mask, vec![0x05, 0xFF]);
    assert!(bm.pinned);

    let bop = parse_args([
        "bit", "op", "and", "dau:w", "dau:d1", "dau:d2", "--ttl-ms", "60000",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = bop.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::BitOp);
    let bo = BitOpReq::decode(&payload).unwrap();
    assert_eq!(bo.op, metatron_core::BitOpKind::And);
    assert_eq!(bo.dst_key, b"dau:w");
    assert_eq!(bo.src_keys, vec![b"dau:d1".to_vec(), b"dau:d2".to_vec()]);
    assert_eq!(bo.ttl_ms, 60_000);

    let enq = parse_args([
        "q",
        "enqueue",
        "jobs",
        "payload-1",
        "--dedup",
        "d1",
        "--priority",
        "high",
        "--delay-ms",
        "250",
        "--max-retries",
        "5",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = enq.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::QEnqueue);
    let qe = QEnqueueReq::decode(&payload).unwrap();
    assert_eq!(qe.queue, "jobs");
    assert_eq!(qe.dedup_key.as_deref(), Some(b"d1".as_slice()));
    assert_eq!(qe.priority, JobPriority::High);
    assert_eq!(qe.delay_ms, 250);
    assert_eq!(qe.max_retries, 5);
    assert_eq!(qe.payload, b"payload-1");

    let enq_def = parse_args(["q", "enqueue", "jobs", "p"]).unwrap();
    let Command::QEnqueue(qe_def) = enq_def.command else {
        panic!("expected enqueue");
    };
    assert_eq!(qe_def.max_retries, DEFAULT_MAX_RETRIES);

    let ql = parse_args(["q", "lease", "jobs"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = ql.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::QLeaseJob);
    assert_eq!(
        QLeaseJobReq::decode(&payload).unwrap().visibility_ms,
        DEFAULT_VISIBILITY_MS
    );

    let qack = parse_args([
        "q",
        "ack",
        "jobs",
        "99",
        "7",
        "--result",
        "done",
        "--result-ttl-ms",
        "5000",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = qack.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::QAck);
    let qa = QAckReq::decode(&payload).unwrap();
    assert_eq!(qa.job_id, JobId(99));
    assert_eq!(qa.fencing_token, 7);
    assert_eq!(qa.result.as_deref(), Some(b"done".as_slice()));
    assert_eq!(qa.result_ttl_ms, 5000);

    let qnack = parse_args(["q", "nack", "jobs", "99", "7", "--delay-ms", "1500"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = qnack.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::QNack);
    assert_eq!(QNackReq::decode(&payload).unwrap().requeue_delay_ms, 1500);

    let peek = parse_args(["q", "dlq-peek", "jobs"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = peek.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::QDlqPeek);
    assert_eq!(
        QDlqPeekReq::decode(&payload).unwrap().limit,
        DEFAULT_DLQ_LIMIT
    );

    let req_dlq = parse_args(["q", "dlq-requeue", "jobs", "55"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = req_dlq.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::QDlqRequeue);
    assert_eq!(QDlqRequeueReq::decode(&payload).unwrap().job_id, JobId(55));

    let qstats = parse_args(["q", "stats", "jobs"]).unwrap();
    let WireRequest::Mtr { op, payload, .. } = qstats.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::QStats);
    assert_eq!(QStatsReq::decode(&payload).unwrap().queue, "jobs");
}

#[test]
fn mtr_client_auth_and_chunked_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();

        let auth_frame = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(auth_frame.header.opcode, MtrOp::Auth);
        assert_eq!(auth_frame.header.ns_id, 3);
        let auth_req = AuthReq::decode(&auth_frame.payload).unwrap();
        assert_eq!(auth_req.username, "root");
        assert_eq!(auth_req.password, "pw");
        let auth_resp = AuthResp {
            ns_id: NsId(3),
            perms: PermMask::ALL,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, 0, auth_frame.header.req_id, 3, auth_resp),
        )
        .unwrap();

        let mut st = ChunkStreamState::new();
        let mut received = Vec::new();
        let req_id = loop {
            let f = read_frame(&mut sock).unwrap().unwrap();
            assert_eq!(f.header.opcode, MtrOp::Set);
            assert_eq!(f.header.ns_id, 3);
            received.extend_from_slice(&f.payload);
            match st.advance(&f.header).unwrap() {
                ChunkStatus::More => {}
                ChunkStatus::End => break f.header.req_id,
                other => panic!("unexpected chunk status: {other:?}"),
            }
        };
        assert_eq!(received.len(), 2500);

        for (seq, part) in received.chunks(800).enumerate() {
            let is_last = (seq + 1) * 800 >= received.len();
            let cflag = if is_last {
                FLAG_CHUNK_END
            } else {
                FLAG_CHUNK_MORE
            };
            let reply = MtrFrame {
                header: MtrHeader {
                    magic: MTR1_MAGIC,
                    version: MTR1_VERSION,
                    opcode: MtrOp::Ok,
                    flags: FLAG_CRC32C | cflag,
                    req_id,
                    ns_id: 3,
                    payload_len: part.len() as u32,
                    crc32c: 0,
                    chunk_seq: seq as u32,
                },
                payload: part.to_vec(),
            };
            write_frame(&mut sock, &reply).unwrap();
        }

        let err_req = read_frame(&mut sock).unwrap().unwrap();
        let err_payload = ErrResp::from_error(&MetatronError::NotFound("missing".into()))
            .encode()
            .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Err, 0, err_req.header.req_id, 3, err_payload),
        )
        .unwrap();
    });

    let mut client = MtrClient::connect(&addr).unwrap();
    let auth = client.authenticate(3, "root", "pw").unwrap();
    assert_eq!(auth.ns_id, NsId(3));
    assert_eq!(auth.perms, PermMask::ALL);

    let big: Vec<u8> = (0..2500).map(|i| (i % 251) as u8).collect();
    let resp = client
        .request_chunked(MtrOp::Set, FLAG_CRC32C, &big, 1000)
        .unwrap();
    assert_eq!(resp.header.opcode, MtrOp::Ok);
    assert_eq!(resp.payload, big);

    let err = client.request(MtrOp::Get, 0, b"nope").unwrap_err();
    assert!(matches!(err, MetatronError::NotFound(_)));

    server.join().unwrap();
}

#[test]
fn ctl_client_roundtrip() {
    let dir = std::env::temp_dir().join(format!("metatron-ctl-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("ctl.sock");

    let listener = UnixListener::bind(&sock_path).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let req = read_ctl_frame(&mut stream).unwrap().unwrap();
        assert_eq!(req.header.op, CtlOp::Status);
        write_ctl_frame(
            &mut stream,
            &CtlFrame::response(CtlOp::Status, 200, b"node=1 state=ready".to_vec()),
        )
        .unwrap();

        let req2 = read_ctl_frame(&mut stream).unwrap().unwrap();
        assert_eq!(req2.header.op, CtlOp::SlowLog);
        let entries = vec![SlowQueryEntry {
            id: 1,
            ts_ms: 1234,
            duration_us: 900,
            ns_id: NsId(2),
            core_id: 0,
            op: MtrOp::Get as u16,
            key_preview: "hot:key".into(),
        }];
        let json = serde_json::to_vec(&entries).unwrap();
        write_ctl_frame(&mut stream, &CtlFrame::response(CtlOp::SlowLog, 0, json)).unwrap();
    });

    let mut ctl = CtlClient::connect(&sock_path).unwrap();
    let st = ctl.call(CtlOp::Status, &[]).unwrap();
    assert_eq!(
        format_ctl_response(CtlOp::Status, &st).unwrap(),
        "node=1 state=ready"
    );

    let sl = ctl.call(CtlOp::SlowLog, &[]).unwrap();
    let sl_text = format_ctl_response(CtlOp::SlowLog, &sl).unwrap();
    assert!(sl_text.contains("duration_us=900"));
    assert!(sl_text.contains("key=hot:key"));

    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn analyze_report_formatting() {
    let report = AnalyzeReport {
        mode_perf: true,
        owner_core: 2,
        cross_core_hop: false,
        simd_probe_steps: 4,
        slab_alloc_bytes: 128,
        cache_admit: true,
        dedup_hit: false,
        wal_commit_us: 15,
        total_us: 42,
        pmu_cycles: 1000,
        pmu_instructions: 2000,
        pmu_cache_misses: 3,
        pmu_branch_misses: 1,
        pmu_mode: PmuMode::HwPmu,
    };
    let payload = ValueResp {
        value: Some(b"hello".to_vec()),
        analyze_bytes: Some(report.encode().to_vec()),
    }
    .encode()
    .unwrap();
    let frame = MtrFrame::new(MtrOp::Ok, FLAG_PERF, 1, 0, payload);
    let formatted =
        format_mtr_response(&Command::KvGet(KeyReq { key: b"k".to_vec() }), &frame).unwrap();

    assert_eq!(formatted, format!("hello\n{}", report.format_text()));
}

#[test]
fn cluster_and_repl_cli_commands() {
    let ns_repl = parse_args([
        "ns",
        "create",
        "10",
        "durable-q",
        "--mode",
        "durable",
        "--ram-mb",
        "64",
        "--default-ttl-ms",
        "60000",
        "--repl-mode",
        "semisync",
        "--rf",
        "2",
    ])
    .unwrap();
    let WireRequest::Mtr { op, payload, .. } = ns_repl.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::NsCreate);
    let decoded = NsCreateReq::decode(&payload).unwrap();
    assert_eq!(decoded.replication_factor, 2);

    assert_eq!(
        parse_args(["cluster", "status"])
            .unwrap()
            .compile()
            .unwrap(),
        WireRequest::Mtr {
            op: MtrOp::ClusterStatus,
            flags: 0,
            payload: Vec::new(),
        }
    );
    assert_eq!(
        parse_args(["cluster", "slots"]).unwrap().compile().unwrap(),
        WireRequest::Mtr {
            op: MtrOp::ClusterSlots,
            flags: 0,
            payload: Vec::new(),
        }
    );
    assert_eq!(
        parse_args(["repl", "status"]).unwrap().compile().unwrap(),
        WireRequest::Mtr {
            op: MtrOp::ReplStatus,
            flags: 0,
            payload: Vec::new(),
        }
    );
    let join = parse_args([
        "cluster",
        "join",
        "2",
        "127.0.0.1:7421",
        "127.0.0.1:7521",
        "--cores",
        "4",
    ])
    .unwrap();
    let WireRequest::Mtr { op, .. } = join.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::ClusterJoin);

    let promote = parse_args(["cluster", "promote", "10", "2", "--min-epoch", "3"]).unwrap();
    let WireRequest::Mtr { op, .. } = promote.compile().unwrap() else {
        panic!("expected mtr");
    };
    assert_eq!(op, MtrOp::ClusterPromote);
}
