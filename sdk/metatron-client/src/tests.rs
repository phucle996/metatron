use std::ffi::{CStr, CString};
use std::net::TcpListener;
use std::ptr;
use std::thread;

use crate::ffi::{
    MTR_OK, MtrAckOpts, MtrAckResult, MtrBytes, MtrCasOpts, MtrEnqueueOpts, MtrEnqueueResult,
    MtrLeaseJobResult, MtrLeaseOpts, MtrLeaseResult, MtrRateLimitResult, mtr_auth, mtr_cas,
    mtr_close, mtr_connect, mtr_del, mtr_free_bytes, mtr_get, mtr_incr, mtr_last_analyze,
    mtr_last_error, mtr_lease_acquire, mtr_lease_release, mtr_lease_renew, mtr_ping, mtr_q_ack,
    mtr_q_enqueue, mtr_q_lease_job, mtr_q_nack, mtr_rate_limit, mtr_set, mtr_set_analyze,
    mtr_set_perf,
};
use crate::{
    AuthReq, AuthResp, BoolResp, CasReq, CasResp, ChunkStatus, ChunkStreamState, Error,
    FLAG_ANALYZE, FLAG_CHUNK_ABORT, FLAG_CHUNK_END, FLAG_CHUNK_MORE, FLAG_CRC32C, FLAG_PERF,
    HDelReq, HGetReq, HSetReq, IncrReq, IncrResp, JobPriority, KeyReq, LeaseAcquireReq,
    LeaseReleaseReq, LeaseRenewReq, LeaseResp, MGetReq, MGetResp, MSetReq, MTR1_HEADER_LEN,
    MTR1_MAGIC, MTR1_MAX_FRAME_LEN, MTR1_VERSION, MetatronClient, MtrFrame, MtrHeader, MtrOp,
    PERM_ALL, QAckReq, QAckResp, QDlqItem, QDlqPeekReq, QDlqPeekResp, QDlqRequeueReq, QEnqueueReq,
    QEnqueueResp, QLeaseJobReq, QLeaseJobResp, QNackReq, QStatsReq, QStatsResp, RateLimitReq,
    RateLimitResp, SetReq, TouchReq, TtlResp, ValueResp, WirePayload, ZAddReq, ZRangeReq,
    ZRangeResp, ZRemReq, crc32c, encode_frame, read_frame, read_frame_bytes, write_frame,
};

#[test]
fn crc32c_vectors() {
    assert_eq!(crc32c(b""), 0x0000_0000);
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn frame_wire_roundtrip() {
    let payload = b"hello-mtr1".to_vec();
    let frame = MtrFrame::new(MtrOp::Set, FLAG_CRC32C | FLAG_ANALYZE, 42, 7, payload);
    let encoded = encode_frame(&frame).unwrap();
    assert_eq!(&encoded[0..4], &MTR1_MAGIC);
    assert_eq!(encoded.len(), MTR1_HEADER_LEN + 10);

    let (decoded, consumed) = read_frame_bytes(&encoded).unwrap().unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded.header.opcode, MtrOp::Set);
    assert_eq!(decoded.header.req_id, 42);
    assert_eq!(decoded.header.ns_id, 7);
    assert_eq!(decoded.payload, b"hello-mtr1");

    let mut bad = encoded.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xFF;
    assert!(matches!(read_frame_bytes(&bad), Err(Error::CorruptData(_))));

    let over_hdr = MtrHeader {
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
        MtrHeader::decode(&over_hdr),
        Err(Error::Protocol(_))
    ));
}

#[test]
fn chunk_stream_machine() {
    let mut st = ChunkStreamState::new();
    let hdr = |flags: u32, seq: u32| MtrHeader {
        magic: MTR1_MAGIC,
        version: MTR1_VERSION,
        opcode: MtrOp::Set,
        flags,
        req_id: 1,
        ns_id: 1,
        payload_len: 0,
        crc32c: 0,
        chunk_seq: seq,
    };

    assert_eq!(
        st.advance(&hdr(FLAG_CHUNK_MORE, 0)).unwrap(),
        ChunkStatus::More
    );
    assert_eq!(
        st.advance(&hdr(FLAG_CHUNK_END, 1)).unwrap(),
        ChunkStatus::End
    );
    assert!(st.is_finished());

    st.reset();
    assert_eq!(
        st.advance(&hdr(FLAG_CHUNK_MORE, 0)).unwrap(),
        ChunkStatus::More
    );
    assert_eq!(
        st.advance(&hdr(FLAG_CHUNK_ABORT, 1)).unwrap(),
        ChunkStatus::Aborted
    );
    assert!(st.is_finished());
}

#[test]
fn client_all_ops_and_chunked() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Auth);
        assert_eq!(f.header.ns_id, 5);
        let req = AuthReq::decode(&f.payload).unwrap();
        assert_eq!(req.username, "root");
        assert_eq!(req.password, "pw");
        let resp = AuthResp {
            ns_id: 5,
            perms: PERM_ALL,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Ping);
        assert_eq!(
            f.header.flags & (FLAG_ANALYZE | FLAG_PERF),
            FLAG_ANALYZE | FLAG_PERF
        );
        write_frame(
            &mut sock,
            &MtrFrame::new(
                MtrOp::Pong,
                FLAG_CRC32C | FLAG_ANALYZE | FLAG_PERF,
                f.header.req_id,
                5,
                vec![0xAB; 64],
            ),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Set);
        let s = SetReq::decode(&f.payload).unwrap();
        assert_eq!(s.key, b"k1");
        let resp = BoolResp {
            ok: true,
            analyze_bytes: Some(b"trace-set".to_vec()),
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Get);
        assert_eq!(KeyReq::decode(&f.payload).unwrap().key, b"k1");
        let resp = ValueResp {
            value: Some(b"v1".to_vec()),
            analyze_bytes: Some(b"trace-get".to_vec()),
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::MGet);
        assert_eq!(MGetReq::decode(&f.payload).unwrap().keys.len(), 2);
        let resp = MGetResp {
            values: vec![Some(b"v1".to_vec()), None],
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::MSet);
        assert_eq!(MSetReq::decode(&f.payload).unwrap().items.len(), 1);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Del);
        let resp = BoolResp {
            ok: true,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Cas);
        let cas_req = CasReq::decode(&f.payload).unwrap();
        assert_eq!(cas_req.expected.as_deref(), Some(b"old".as_slice()));
        let resp = CasResp {
            swapped: true,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Incr);
        assert_eq!(IncrReq::decode(&f.payload).unwrap().delta, 3);
        let resp = IncrResp {
            value: 13,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Ttl);
        let resp = TtlResp { ttl_ms: 4200 }.encode().unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Touch);
        assert_eq!(TouchReq::decode(&f.payload).unwrap().ttl_ms, 9000);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::RateLimit);
        assert_eq!(RateLimitReq::decode(&f.payload).unwrap().limit, 10);
        let resp = RateLimitResp {
            allowed: true,
            remaining: 9,
            retry_after_ms: 0,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::LeaseAcquire);
        assert_eq!(LeaseAcquireReq::decode(&f.payload).unwrap().owner, b"n1");
        let resp = LeaseResp {
            acquired: true,
            fencing_token: 77,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::LeaseRenew);
        assert_eq!(LeaseRenewReq::decode(&f.payload).unwrap().fencing_token, 77);
        let resp = LeaseResp {
            acquired: true,
            fencing_token: 77,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::LeaseRelease);
        assert_eq!(
            LeaseReleaseReq::decode(&f.payload).unwrap().fencing_token,
            77
        );
        let resp = BoolResp {
            ok: true,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::HSet);
        assert_eq!(HSetReq::decode(&f.payload).unwrap().field, b"f1");
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::HGet);
        assert_eq!(HGetReq::decode(&f.payload).unwrap().field, b"f1");
        let resp = ValueResp {
            value: Some(b"hv".to_vec()),
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::HDel);
        assert_eq!(HDelReq::decode(&f.payload).unwrap().field, b"f1");
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::ZAdd);
        assert_eq!(ZAddReq::decode(&f.payload).unwrap().score, 1.5);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::ZRange);
        assert_eq!(ZRangeReq::decode(&f.payload).unwrap().stop, -1);
        let resp = ZRangeResp {
            items: vec![(b"m1".to_vec(), 1.5)],
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::ZRem);
        assert_eq!(ZRemReq::decode(&f.payload).unwrap().member, b"m1");
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QEnqueue);
        assert_eq!(QEnqueueReq::decode(&f.payload).unwrap().queue, "jobs");
        let resp = QEnqueueResp {
            job_id: 101,
            dedup_cache_hit: false,
            cached_result: None,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QLeaseJob);
        assert_eq!(QLeaseJobReq::decode(&f.payload).unwrap().queue, "jobs");
        let resp = QLeaseJobResp {
            job_id: Some(101),
            fencing_token: 9,
            attempts: 1,
            dedup_key: Some(b"dk".to_vec()),
            payload: b"work".to_vec(),
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QAck);
        assert_eq!(QAckReq::decode(&f.payload).unwrap().job_id, 101);
        let resp = QAckResp {
            ok: true,
            cache_skipped_pressure: false,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QNack);
        assert_eq!(QNackReq::decode(&f.payload).unwrap().job_id, 101);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QDlqPeek);
        assert_eq!(QDlqPeekReq::decode(&f.payload).unwrap().limit, 5);
        let resp = QDlqPeekResp {
            items: vec![QDlqItem {
                job_id: 202,
                attempts: 3,
                payload: b"dead".to_vec(),
            }],
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QDlqRequeue);
        assert_eq!(QDlqRequeueReq::decode(&f.payload).unwrap().job_id, 202);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QStats);
        assert_eq!(QStatsReq::decode(&f.payload).unwrap().queue, "jobs");
        let resp = QStatsResp {
            ready_high: 1,
            ready_normal: 2,
            ready_low: 3,
            delayed: 4,
            inflight: 5,
            dlq: 6,
            queue_ram_used: 1024,
            queue_ram_limit: 8192,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 5, resp),
        )
        .unwrap();

        let mut st = ChunkStreamState::new();
        let mut received = Vec::new();
        let req_id = loop {
            let chunk = read_frame(&mut sock).unwrap().unwrap();
            received.extend_from_slice(&chunk.payload);
            match st.advance(&chunk.header).unwrap() {
                ChunkStatus::More => {}
                ChunkStatus::End => break chunk.header.req_id,
                other => panic!("unexpected chunk status: {other:?}"),
            }
        };
        assert_eq!(received.len(), 2048);
        for (seq, part) in received.chunks(700).enumerate() {
            let last = (seq + 1) * 700 >= received.len();
            let cflag = if last {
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
                    ns_id: 5,
                    payload_len: part.len() as u32,
                    crc32c: 0,
                    chunk_seq: seq as u32,
                },
                payload: part.to_vec(),
            };
            write_frame(&mut sock, &reply).unwrap();
        }
    });

    let mut cli = MetatronClient::connect(&addr).unwrap();
    let auth = cli.auth(5, "root", "pw").unwrap();
    assert_eq!(auth.ns_id, 5);
    assert_eq!(cli.ns_id(), 5);
    assert_eq!(cli.perms(), PERM_ALL);

    cli.set_analyze(true);
    cli.set_perf(true);
    cli.ping().unwrap();
    assert_eq!(cli.last_analyze(), Some([0xAB; 64].as_slice()));

    assert!(cli.set(b"k1", b"v1", 5000, false).unwrap());
    assert_eq!(cli.last_analyze(), Some(b"trace-set".as_slice()));
    assert_eq!(cli.get(b"k1").unwrap(), Some(b"v1".to_vec()));
    assert_eq!(cli.last_analyze(), Some(b"trace-get".as_slice()));
    assert_eq!(
        cli.mget(&[b"k1", b"k2"]).unwrap(),
        vec![Some(b"v1".to_vec()), None]
    );
    assert!(
        cli.mset(&[SetReq {
            key: b"k1".to_vec(),
            value: b"v1".to_vec(),
            ttl_ms: 0,
            pinned: false
        }])
        .unwrap()
    );
    assert!(cli.del(b"k1").unwrap());
    assert!(cli.cas(b"k1", Some(b"old"), b"new", 1000).unwrap());
    assert_eq!(cli.incr(b"ctr", 3, 0).unwrap(), 13);
    assert_eq!(cli.ttl(b"k1").unwrap(), 4200);
    assert!(cli.touch(b"k1", 9000).unwrap());

    let rl = cli.rate_limit(b"ip:1", 10, 60_000, 1).unwrap();
    assert!(rl.allowed);
    assert_eq!(rl.remaining, 9);

    let l = cli.lease_acquire(b"lk", b"n1", 30_000).unwrap();
    assert!(l.acquired);
    assert_eq!(l.fencing_token, 77);
    let r = cli.lease_renew(b"lk", b"n1", 77, 30_000).unwrap();
    assert!(r.acquired);
    assert!(cli.lease_release(b"lk", b"n1", 77).unwrap());

    assert!(cli.hset(b"h", b"f1", b"hv", 0).unwrap());
    assert_eq!(cli.hget(b"h", b"f1").unwrap(), Some(b"hv".to_vec()));
    assert!(cli.hdel(b"h", b"f1").unwrap());

    assert!(cli.zadd(b"z", 1.5, b"m1", 0).unwrap());
    assert_eq!(
        cli.zrange(b"z", 0, -1).unwrap(),
        vec![(b"m1".to_vec(), 1.5)]
    );
    assert!(cli.zrem(b"z", b"m1").unwrap());

    let enq = cli
        .q_enqueue(&QEnqueueReq {
            queue: "jobs".into(),
            dedup_key: Some(b"dk".to_vec()),
            priority: JobPriority::High,
            delay_ms: 0,
            max_retries: 3,
            payload: b"work".to_vec(),
        })
        .unwrap();
    assert_eq!(enq.job_id, 101);
    let leased = cli.q_lease_job("jobs", 15_000).unwrap();
    assert_eq!(leased.job_id, Some(101));
    assert_eq!(leased.fencing_token, 9);
    let ack = cli
        .q_ack(&QAckReq {
            queue: "jobs".into(),
            job_id: 101,
            fencing_token: 9,
            result: Some(b"ok".to_vec()),
            result_ttl_ms: 10_000,
        })
        .unwrap();
    assert!(ack.ok);
    assert!(cli.q_nack("jobs", 101, 9, 500).unwrap());
    let dlq = cli.q_dlq_peek("jobs", 5).unwrap();
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].job_id, 202);
    assert!(cli.q_dlq_requeue("jobs", 202).unwrap());
    let stats = cli.q_stats("jobs").unwrap();
    assert_eq!(stats.inflight, 5);
    assert_eq!(stats.dlq, 6);

    let big = vec![0x5Au8; 2048];
    let echoed = cli
        .request_chunked(MtrOp::Set, FLAG_CRC32C, &big, 600)
        .unwrap();
    assert_eq!(echoed.payload, big);

    server.join().unwrap();
}

#[test]
fn ffi_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Auth);
        let resp = AuthResp {
            ns_id: 2,
            perms: PERM_ALL,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Ping);
        write_frame(
            &mut sock,
            &MtrFrame::new(
                MtrOp::Pong,
                FLAG_CRC32C | FLAG_ANALYZE,
                f.header.req_id,
                2,
                b"an".to_vec(),
            ),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Set);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Get);
        let resp = ValueResp {
            value: Some(b"val".to_vec()),
            analyze_bytes: Some(b"an-get".to_vec()),
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Del);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Cas);
        let resp = CasResp {
            swapped: true,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::Incr);
        let resp = IncrResp {
            value: 99,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::RateLimit);
        let resp = RateLimitResp {
            allowed: true,
            remaining: 4,
            retry_after_ms: 0,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::LeaseAcquire);
        let resp = LeaseResp {
            acquired: true,
            fencing_token: 12,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::LeaseRenew);
        let resp = LeaseResp {
            acquired: true,
            fencing_token: 12,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::LeaseRelease);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, Vec::new()),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QEnqueue);
        let resp = QEnqueueResp {
            job_id: 7,
            dedup_cache_hit: false,
            cached_result: None,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QLeaseJob);
        let resp = QLeaseJobResp {
            job_id: Some(7),
            fencing_token: 3,
            attempts: 1,
            dedup_key: None,
            payload: b"job".to_vec(),
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QAck);
        let resp = QAckResp {
            ok: true,
            cache_skipped_pressure: false,
            analyze_bytes: None,
        }
        .encode()
        .unwrap();
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, resp),
        )
        .unwrap();

        let f = read_frame(&mut sock).unwrap().unwrap();
        assert_eq!(f.header.opcode, MtrOp::QNack);
        write_frame(
            &mut sock,
            &MtrFrame::new(MtrOp::Ok, FLAG_CRC32C, f.header.req_id, 2, Vec::new()),
        )
        .unwrap();
    });

    let c_addr = CString::new(addr).unwrap();
    let c_user = CString::new("root").unwrap();
    let c_pass = CString::new("pw").unwrap();
    let c_queue = CString::new("jobs").unwrap();

    // SAFETY: Exercising C ABI with valid local buffers and freeing all returned MtrBytes.
    unsafe {
        let h = mtr_connect(c_addr.as_ptr());
        assert!(!h.is_null());

        let mut ns_id = 0u32;
        let mut perms = 0u32;
        assert_eq!(
            mtr_auth(
                h,
                2,
                c_user.as_ptr(),
                c_pass.as_ptr(),
                &mut ns_id,
                &mut perms
            ),
            MTR_OK
        );
        assert_eq!(ns_id, 2);
        assert_eq!(perms, PERM_ALL);

        mtr_set_analyze(h, 1);
        mtr_set_perf(h, 0);
        assert_eq!(mtr_ping(h), MTR_OK);

        assert_eq!(
            mtr_set(h, b"k".as_ptr(), 1, b"val".as_ptr(), 3, 1000, 0),
            MTR_OK
        );

        let mut found = 0u8;
        let mut out_val = MtrBytes {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        assert_eq!(
            mtr_get(h, b"k".as_ptr(), 1, &mut found, &mut out_val),
            MTR_OK
        );
        assert_eq!(found, 1);
        assert_eq!(std::slice::from_raw_parts(out_val.ptr, out_val.len), b"val");
        mtr_free_bytes(out_val);

        let mut has_an = 0u8;
        let mut an_bytes = MtrBytes {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        assert_eq!(mtr_last_analyze(h, &mut has_an, &mut an_bytes), MTR_OK);
        assert_eq!(has_an, 1);
        assert_eq!(
            std::slice::from_raw_parts(an_bytes.ptr, an_bytes.len),
            b"an-get"
        );
        mtr_free_bytes(an_bytes);

        let mut deleted = 0u8;
        assert_eq!(mtr_del(h, b"k".as_ptr(), 1, &mut deleted), MTR_OK);
        assert_eq!(deleted, 1);

        let cas_opts = MtrCasOpts {
            expected_ptr: ptr::null(),
            expected_len: 0,
            has_expected: 0,
            new_val_ptr: b"nv".as_ptr(),
            new_val_len: 2,
            ttl_ms: 500,
        };
        let mut swapped = 0u8;
        assert_eq!(
            mtr_cas(h, b"k".as_ptr(), 1, &cas_opts, &mut swapped),
            MTR_OK
        );
        assert_eq!(swapped, 1);

        let mut counter = 0i64;
        assert_eq!(mtr_incr(h, b"c".as_ptr(), 1, 1, 0, &mut counter), MTR_OK);
        assert_eq!(counter, 99);

        let mut rl = MtrRateLimitResult::default();
        assert_eq!(
            mtr_rate_limit(h, b"r".as_ptr(), 1, 5, 1000, 1, &mut rl),
            MTR_OK
        );
        assert_eq!(rl.allowed, 1);
        assert_eq!(rl.remaining, 4);

        let mut lease = MtrLeaseResult::default();
        assert_eq!(
            mtr_lease_acquire(h, b"l".as_ptr(), 1, b"o".as_ptr(), 1, 5000, &mut lease),
            MTR_OK
        );
        assert_eq!(lease.fencing_token, 12);

        let lopts = MtrLeaseOpts {
            owner_ptr: b"o".as_ptr(),
            owner_len: 1,
            fencing_token: 12,
            ttl_ms: 5000,
        };
        assert_eq!(
            mtr_lease_renew(h, b"l".as_ptr(), 1, &lopts, &mut lease),
            MTR_OK
        );
        let mut released = 0u8;
        assert_eq!(
            mtr_lease_release(h, b"l".as_ptr(), 1, &lopts, &mut released),
            MTR_OK
        );
        assert_eq!(released, 1);

        let enq_opts = MtrEnqueueOpts {
            dedup_ptr: ptr::null(),
            dedup_len: 0,
            has_dedup: 0,
            priority: 1,
            delay_ms: 0,
            max_retries: 3,
            payload_ptr: b"job".as_ptr(),
            payload_len: 3,
        };
        let mut enq_res = MtrEnqueueResult {
            job_id: 0,
            dedup_cache_hit: 0,
            has_cached_result: 0,
            cached_result: MtrBytes {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
        };
        assert_eq!(
            mtr_q_enqueue(h, c_queue.as_ptr(), &enq_opts, &mut enq_res),
            MTR_OK
        );
        assert_eq!(enq_res.job_id, 7);
        mtr_free_bytes(enq_res.cached_result);

        let mut lj = MtrLeaseJobResult {
            has_job: 0,
            job_id: 0,
            fencing_token: 0,
            attempts: 0,
            has_dedup: 0,
            dedup_key: MtrBytes {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
            payload: MtrBytes {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
        };
        assert_eq!(mtr_q_lease_job(h, c_queue.as_ptr(), 5000, &mut lj), MTR_OK);
        assert_eq!(lj.has_job, 1);
        assert_eq!(lj.job_id, 7);
        mtr_free_bytes(lj.dedup_key);
        mtr_free_bytes(lj.payload);

        let ack_opts = MtrAckOpts {
            job_id: 7,
            fencing_token: 3,
            result_ptr: ptr::null(),
            result_len: 0,
            has_result: 0,
            result_ttl_ms: 0,
        };
        let mut ack_res = MtrAckResult::default();
        assert_eq!(
            mtr_q_ack(h, c_queue.as_ptr(), &ack_opts, &mut ack_res),
            MTR_OK
        );
        assert_eq!(ack_res.ok, 1);

        let mut nack_ok = 0u8;
        assert_eq!(
            mtr_q_nack(h, c_queue.as_ptr(), 7, 3, 100, &mut nack_ok),
            MTR_OK
        );
        assert_eq!(nack_ok, 1);

        let err_str = CStr::from_ptr(mtr_last_error(h)).to_str().unwrap();
        assert!(err_str.is_empty());

        mtr_close(h);
    }

    server.join().unwrap();
}

#[test]
fn bitmask_client_and_ffi_roundtrip() {
    use crate::ffi::{
        MtrBitMaskOpts, MtrBitMaskResult, MtrBitOpOpts, MtrBitOpResult, MtrBitSetOpts,
        mtr_bit_count, mtr_bit_get, mtr_bit_mask, mtr_bit_op, mtr_bit_pos, mtr_bit_set,
    };
    use crate::{
        BitCountReq, BitCountResp, BitGetReq, BitMaskReq, BitMaskResp, BitOpKind, BitOpReq,
        BitOpResp, BitPosReq, BitPosResp, BitSetReq,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        while let Some(req) = read_frame(&mut sock).unwrap() {
            let payload = match req.header.opcode {
                MtrOp::BitSet => {
                    let r = BitSetReq::decode(&req.payload).unwrap();
                    assert_eq!(r.bit_offset, 5);
                    BoolResp {
                        ok: false,
                        analyze_bytes: None,
                    }
                    .encode()
                    .unwrap()
                }
                MtrOp::BitGet => {
                    let r = BitGetReq::decode(&req.payload).unwrap();
                    assert_eq!(r.bit_offset, 5);
                    BoolResp {
                        ok: true,
                        analyze_bytes: None,
                    }
                    .encode()
                    .unwrap()
                }
                MtrOp::BitCount => {
                    let r = BitCountReq::decode(&req.payload).unwrap();
                    assert_eq!((r.start_byte, r.end_byte), (0, -1));
                    BitCountResp {
                        count: 3,
                        analyze_bytes: None,
                    }
                    .encode()
                    .unwrap()
                }
                MtrOp::BitPos => {
                    let r = BitPosReq::decode(&req.payload).unwrap();
                    assert!(r.bit);
                    BitPosResp {
                        pos: 5,
                        analyze_bytes: None,
                    }
                    .encode()
                    .unwrap()
                }
                MtrOp::BitMask => {
                    let r = BitMaskReq::decode(&req.payload).unwrap();
                    assert_eq!(r.op, BitOpKind::Or);
                    BitMaskResp {
                        previous: vec![0x00],
                        current: r.mask,
                        popcount: 2,
                        analyze_bytes: None,
                    }
                    .encode()
                    .unwrap()
                }
                MtrOp::BitOp => {
                    let r = BitOpReq::decode(&req.payload).unwrap();
                    assert_eq!(r.op, BitOpKind::And);
                    assert_eq!(r.src_keys.len(), 2);
                    BitOpResp {
                        byte_len: 2,
                        popcount: 1,
                        analyze_bytes: None,
                    }
                    .encode()
                    .unwrap()
                }
                other => panic!("unexpected opcode: {other:?}"),
            };
            write_frame(
                &mut sock,
                &MtrFrame::new(MtrOp::Ok, 0, req.header.req_id, req.header.ns_id, payload),
            )
            .unwrap();
        }
    });

    let c_addr = CString::new(addr).unwrap();
    // SAFETY: Calling our C ABI with valid buffers and freeing all returned bytes.
    unsafe {
        let h = mtr_connect(c_addr.as_ptr());
        assert!(!h.is_null());

        let set_opts = MtrBitSetOpts {
            bit_offset: 5,
            value: 1,
            ttl_ms: 60_000,
            pinned: 0,
        };
        let mut prev = 9u8;
        assert_eq!(
            mtr_bit_set(h, b"bm".as_ptr(), 2, &set_opts, &mut prev),
            MTR_OK
        );
        assert_eq!(prev, 0);

        let mut val = 0u8;
        assert_eq!(mtr_bit_get(h, b"bm".as_ptr(), 2, 5, &mut val), MTR_OK);
        assert_eq!(val, 1);

        let mut cnt = 0u64;
        assert_eq!(mtr_bit_count(h, b"bm".as_ptr(), 2, 0, -1, &mut cnt), MTR_OK);
        assert_eq!(cnt, 3);

        let mut pos = -1i64;
        assert_eq!(
            mtr_bit_pos(h, b"bm".as_ptr(), 2, 1, 0, -1, &mut pos),
            MTR_OK
        );
        assert_eq!(pos, 5);

        let mask = [0x21u8];
        let mask_opts = MtrBitMaskOpts {
            byte_offset: 0,
            op: BitOpKind::Or as u8,
            mask_ptr: mask.as_ptr(),
            mask_len: mask.len(),
            ttl_ms: 60_000,
            pinned: 0,
        };
        let mut mask_res = MtrBitMaskResult {
            previous: MtrBytes {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
            current: MtrBytes {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
            popcount: 0,
        };
        assert_eq!(
            mtr_bit_mask(h, b"bm".as_ptr(), 2, &mask_opts, &mut mask_res),
            MTR_OK
        );
        assert_eq!(mask_res.popcount, 2);
        assert_eq!(mask_res.current.len, 1);
        assert_eq!(*mask_res.current.ptr, 0x21);
        mtr_free_bytes(mask_res.previous);
        mtr_free_bytes(mask_res.current);

        let s1 = b"k1";
        let s2 = b"k2";
        let ptrs = [s1.as_ptr(), s2.as_ptr()];
        let lens = [s1.len(), s2.len()];
        let op_opts = MtrBitOpOpts {
            op: BitOpKind::And as u8,
            src_ptrs: ptrs.as_ptr(),
            src_lens: lens.as_ptr(),
            src_count: 2,
            ttl_ms: 60_000,
            pinned: 0,
        };
        let mut op_res = MtrBitOpResult::default();
        assert_eq!(
            mtr_bit_op(h, b"dst".as_ptr(), 3, &op_opts, &mut op_res),
            MTR_OK
        );
        assert_eq!(op_res.byte_len, 2);
        assert_eq!(op_res.popcount, 1);

        mtr_close(h);
    }

    server.join().unwrap();
}

#[test]
fn smart_cluster_client_auto_redirect_and_mget_mset() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use crate::ffi::{
        mtr_cluster_close, mtr_cluster_connect, mtr_cluster_get, mtr_cluster_set,
        mtr_cluster_set_read_replica,
    };
    use crate::{
        CLUSTER_SLOTS, ClusterNodeEndpoint, ClusterSlotsResp, ErrResp, MetatronClusterClient,
        ReadPreference, route_key_slot,
    };

    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr1 = l1.local_addr().unwrap().to_string();
    let addr2 = l2.local_addr().unwrap().to_string();

    let store1: Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let store2: Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let moved_once = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let spawn_node = |listener: TcpListener,
                      node_id: u32,
                      a1: String,
                      a2: String,
                      store: Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>>,
                      moved_flag: Arc<std::sync::atomic::AtomicBool>| {
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let a1 = a1.clone();
                let a2 = a2.clone();
                let store = Arc::clone(&store);
                let moved_flag = Arc::clone(&moved_flag);
                thread::spawn(move || {
                    let mut sock = stream;
                    while let Ok(Some(req)) = read_frame(&mut sock) {
                        let (op, payload) = match req.header.opcode {
                            MtrOp::Auth => (
                                MtrOp::Ok,
                                AuthResp {
                                    ns_id: req.header.ns_id,
                                    perms: PERM_ALL,
                                }
                                .encode()
                                .unwrap(),
                            ),
                            MtrOp::ClusterSlots => {
                                let owners: Vec<u32> = (0..CLUSTER_SLOTS)
                                    .map(|s| if s % 2 == 0 { 1 } else { 2 })
                                    .collect();
                                (
                                    MtrOp::Ok,
                                    ClusterSlotsResp {
                                        topology_epoch: 5,
                                        slot_owners: owners,
                                        nodes: vec![
                                            ClusterNodeEndpoint {
                                                node_id: 1,
                                                client_addr: a1.clone(),
                                                alive: true,
                                            },
                                            ClusterNodeEndpoint {
                                                node_id: 2,
                                                client_addr: a2.clone(),
                                                alive: true,
                                            },
                                        ],
                                        durable_routes: Vec::new(),
                                    }
                                    .encode()
                                    .unwrap(),
                                )
                            }
                            MtrOp::Set => {
                                let r = SetReq::decode(&req.payload).unwrap();
                                let slot = route_key_slot(req.header.ns_id, &r.key);
                                if node_id == 1
                                    && r.key == b"redirect-me"
                                    && !moved_flag.swap(true, std::sync::atomic::Ordering::SeqCst)
                                {
                                    let err = ErrResp {
                                        code: 301,
                                        message: format!("MOVED 6 {slot} {a2}"),
                                    };
                                    (MtrOp::Err, err.encode().unwrap())
                                } else {
                                    store.lock().unwrap().insert(r.key, r.value);
                                    (
                                        MtrOp::Ok,
                                        BoolResp {
                                            ok: true,
                                            analyze_bytes: None,
                                        }
                                        .encode()
                                        .unwrap(),
                                    )
                                }
                            }
                            MtrOp::Get => {
                                let r = KeyReq::decode(&req.payload).unwrap();
                                let v = store.lock().unwrap().get(&r.key).cloned();
                                (
                                    MtrOp::Ok,
                                    ValueResp {
                                        value: v,
                                        analyze_bytes: None,
                                    }
                                    .encode()
                                    .unwrap(),
                                )
                            }
                            MtrOp::MSet => {
                                let r = MSetReq::decode(&req.payload).unwrap();
                                let mut s = store.lock().unwrap();
                                for item in r.items {
                                    s.insert(item.key, item.value);
                                }
                                (
                                    MtrOp::Ok,
                                    BoolResp {
                                        ok: true,
                                        analyze_bytes: None,
                                    }
                                    .encode()
                                    .unwrap(),
                                )
                            }
                            MtrOp::MGet => {
                                let r = MGetReq::decode(&req.payload).unwrap();
                                let s = store.lock().unwrap();
                                let vals = r.keys.iter().map(|k| s.get(k).cloned()).collect();
                                (
                                    MtrOp::Ok,
                                    MGetResp {
                                        values: vals,
                                        analyze_bytes: None,
                                    }
                                    .encode()
                                    .unwrap(),
                                )
                            }
                            _ => (MtrOp::Ok, Vec::new()),
                        };
                        let _ = write_frame(
                            &mut sock,
                            &MtrFrame::new(op, 0, req.header.req_id, req.header.ns_id, payload),
                        );
                    }
                });
            }
        });
    };

    spawn_node(
        l1,
        1,
        addr1.clone(),
        addr2.clone(),
        Arc::clone(&store1),
        Arc::clone(&moved_once),
    );
    spawn_node(
        l2,
        2,
        addr1.clone(),
        addr2.clone(),
        Arc::clone(&store2),
        Arc::clone(&moved_once),
    );

    let mut cluster = MetatronClusterClient::connect(&[&addr1, &addr2], 10, "app", "pw").unwrap();
    assert_eq!(cluster.topology_epoch(), 5);
    assert_eq!(cluster.node_count(), 2);
    cluster.set_read_preference(ReadPreference::PrimaryOnly);

    // Multi-node MSET & MGET across both even and odd slots (zero CROSSSLOT)
    let mut items = Vec::new();
    let mut keys = Vec::new();
    for i in 0..20u32 {
        let k = format!("cluster:key:{i}").into_bytes();
        let v = format!("val:{i}").into_bytes();
        keys.push(k.clone());
        items.push(SetReq {
            key: k,
            value: v,
            ttl_ms: 60_000,
            pinned: false,
        });
    }
    assert!(cluster.mset(&items).unwrap());
    let key_refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    let got = cluster.mget(&key_refs).unwrap();
    for (i, val) in got.iter().enumerate() {
        assert_eq!(val.as_deref(), Some(format!("val:{i}").as_bytes()));
    }
    assert!(!store1.lock().unwrap().is_empty());
    assert!(!store2.lock().unwrap().is_empty());

    // Automatic 301 MOVED redirect handling
    assert!(
        cluster
            .set(b"redirect-me", b"landed", 60_000, false)
            .unwrap()
    );

    // C ABI smart cluster handle roundtrip
    let seeds_c = CString::new(format!("{addr1},{addr2}")).unwrap();
    let user_c = CString::new("app").unwrap();
    let pass_c = CString::new("pw").unwrap();
    // SAFETY: Valid C strings and local stack output buffers.
    unsafe {
        let ch = mtr_cluster_connect(seeds_c.as_ptr(), 10, user_c.as_ptr(), pass_c.as_ptr());
        assert!(!ch.is_null());
        mtr_cluster_set_read_replica(ch, 0);
        assert_eq!(
            mtr_cluster_set(ch, b"ffi:ck".as_ptr(), 6, b"ok".as_ptr(), 2, 60_000, 0),
            MTR_OK
        );
        let mut found = 0u8;
        let mut out = MtrBytes {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        assert_eq!(
            mtr_cluster_get(ch, b"ffi:ck".as_ptr(), 6, &mut found, &mut out),
            MTR_OK
        );
        assert_eq!(found, 1);
        assert_eq!(std::slice::from_raw_parts(out.ptr, out.len), b"ok");
        mtr_free_bytes(out);
        mtr_cluster_close(ch);
    }
}
