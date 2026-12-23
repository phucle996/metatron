use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use metatron_backup::BackupSummary;
use metatron_config::{ClusterPeerConfig, MetatronConfig};
use metatron_core::{
    BitOpKind, FLAG_ANALYZE, FLAG_CACHE_SKIPPED_PRESSURE, FLAG_CHUNK_END, FLAG_CHUNK_MORE,
    FLAG_CRC32C, FLAG_DEDUP_CACHE_HIT, FLAG_PERF, FLAG_READ_REPLICA, JobId, JobPriority,
    MTR1_MAGIC, MTR1_VERSION, MtrOp, NamespaceMode, NamespaceSpec, NsId, PermMask, ReplicationMode,
    decode_fencing_epoch, route_key_slot,
};
use metatron_observability::{AnalyzeReport, PmuMode};
use metatron_server::MetatronServer;
use metatron_wire::{
    AuthReq, AuthResp, BackupRunReq, BitCountReq, BitCountResp, BitMaskReq, BitMaskResp, BoolResp,
    CasReq, CasResp, ClusterPromoteReq, ClusterSlotsResp, ClusterStatusResp, CtlFrame, CtlOp,
    ErrResp, HDelReq, HGetReq, HSetReq, IncrReq, IncrResp, KeyReq, LeaseAcquireReq,
    LeaseReleaseReq, LeaseRenewReq, LeaseResp, MGetReq, MGetResp, MSetReq, MtrFrame, MtrHeader,
    NsCreateReq, NsDropReq, NsListResp, NsStatsResp, QAckReq, QAckResp, QDlqPeekReq, QDlqPeekResp,
    QDlqRequeueReq, QEnqueueReq, QEnqueueResp, QLeaseJobReq, QLeaseJobResp, QNackReq, QStatsReq,
    QStatsResp, RateLimitReq, RateLimitResp, ReplStatusResp, RestoreRunReq, SetReq, TouchReq,
    TtlResp, UserGrantReq, ValueResp, WirePayload, ZAddReq, ZRangeReq, ZRangeResp, ZRemReq,
    read_ctl_frame, read_frame, write_ctl_frame, write_frame,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "metatron-server-e2e-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn config(&self, metrics_enabled: bool) -> MetatronConfig {
        let mut cfg = MetatronConfig {
            data_dir: self.0.join("data"),
            listen_addr: String::from("127.0.0.1:0"),
            uds_path: self.0.join("metatron.sock"),
            root_password: String::from("root-secret"),
            ..MetatronConfig::default()
        };
        cfg.memory.probe_interval_ms = 60_000;
        cfg.observability.metrics_enabled = metrics_enabled;
        cfg.observability.metrics_addr = String::from("127.0.0.1:0");
        cfg.observability.slow_query_ms = 0;
        cfg
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestClient {
    stream: TcpStream,
    ns_id: u32,
    req_id: u32,
}

impl TestClient {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        Self {
            stream,
            ns_id: 0,
            req_id: 1,
        }
    }

    fn next_id(&mut self) -> u32 {
        let id = self.req_id;
        self.req_id += 1;
        id
    }

    fn call_raw(&mut self, op: MtrOp, flags: u32, ns_id: u32, payload: Vec<u8>) -> MtrFrame {
        let req_id = self.next_id();
        let frame = MtrFrame::new(op, flags, req_id, ns_id, payload);
        write_frame(&mut self.stream, &frame).unwrap();
        self.stream.flush().unwrap();
        let resp = read_frame(&mut self.stream).unwrap().unwrap();
        assert_eq!(resp.header.req_id, req_id);
        resp
    }

    fn call_ok<P: WirePayload>(&mut self, op: MtrOp, flags: u32, req: &P) -> MtrFrame {
        let payload = req.encode().unwrap();
        let resp = self.call_raw(op, flags, self.ns_id, payload);
        assert_eq!(
            resp.header.opcode,
            MtrOp::Ok,
            "expected Ok for {op:?}, got {:?}",
            ErrResp::decode(&resp.payload)
        );
        resp
    }

    fn call_err<P: WirePayload>(&mut self, op: MtrOp, flags: u32, req: &P) -> ErrResp {
        let payload = req.encode().unwrap();
        let resp = self.call_raw(op, flags, self.ns_id, payload);
        assert_eq!(resp.header.opcode, MtrOp::Err);
        ErrResp::decode(&resp.payload).unwrap()
    }

    fn auth(&mut self, ns_id: u32, user: &str, pass: &str) -> Result<AuthResp, ErrResp> {
        let payload = AuthReq {
            username: user.to_owned(),
            password: pass.to_owned(),
        }
        .encode()
        .unwrap();
        let resp = self.call_raw(MtrOp::Auth, 0, ns_id, payload);
        if resp.header.opcode == MtrOp::Ok {
            let auth = AuthResp::decode(&resp.payload).unwrap();
            self.ns_id = auth.ns_id.0;
            Ok(auth)
        } else {
            Err(ErrResp::decode(&resp.payload).unwrap())
        }
    }

    fn send_chunked_ok(
        &mut self,
        op: MtrOp,
        flags: u32,
        payload: &[u8],
        chunk_size: usize,
    ) -> MtrFrame {
        let req_id = self.next_id();
        let total = payload.len().div_ceil(chunk_size);
        for (idx, part) in payload.chunks(chunk_size).enumerate() {
            let cflag = if idx + 1 == total {
                FLAG_CHUNK_END
            } else {
                FLAG_CHUNK_MORE
            };
            let frame = MtrFrame {
                header: MtrHeader {
                    magic: MTR1_MAGIC,
                    version: MTR1_VERSION,
                    opcode: op,
                    flags: flags | cflag,
                    req_id,
                    ns_id: self.ns_id,
                    payload_len: part.len() as u32,
                    crc32c: 0,
                    chunk_seq: idx as u32,
                },
                payload: part.to_vec(),
            };
            write_frame(&mut self.stream, &frame).unwrap();
        }
        self.stream.flush().unwrap();
        let resp = read_frame(&mut self.stream).unwrap().unwrap();
        assert_eq!(resp.header.req_id, req_id);
        assert_eq!(resp.header.opcode, MtrOp::Ok);
        resp
    }
}

fn ctl_call(uds_path: &std::path::Path, op: CtlOp, payload: Vec<u8>) -> CtlFrame {
    let mut stream = UnixStream::connect(uds_path).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write_ctl_frame(&mut stream, &CtlFrame::request(op, payload)).unwrap();
    stream.flush().unwrap();
    read_ctl_frame(&mut stream).unwrap().unwrap()
}

fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn rbac_zero_fallback_analyze_perf_and_metrics() {
    let dir = TestDir::new("rbac");
    let server = MetatronServer::start_for_test(dir.config(true), 2).unwrap();
    let addr = server.listen_addr();
    let metrics_addr = server.metrics_addr().expect("metrics server enabled");

    let mut root = TestClient::connect(addr);
    let pong = root.call_raw(MtrOp::Ping, 0, 0, Vec::new());
    assert_eq!(pong.header.opcode, MtrOp::Pong);

    let auth0 = root.auth(0, "root", "root-secret").unwrap();
    assert_eq!(auth0.ns_id, NsId(0));
    assert_eq!(auth0.perms, PermMask::ALL);

    root.call_ok(
        MtrOp::NsCreate,
        0,
        &NsCreateReq::standalone(NamespaceSpec {
            ns_id: NsId(1),
            name: String::from("tenant-a"),
            mode: NamespaceMode::Ephemeral,
            ram_limit_bytes: 16 * 1024 * 1024,
            default_ttl_ms: 60_000,
        }),
    );

    let mut root_ns1 = TestClient::connect(addr);
    let err = root_ns1.auth(1, "root", "root-secret").unwrap_err();
    assert_eq!(err.code, 401);

    let cross_ns = root.call_raw(
        MtrOp::Get,
        0,
        1,
        KeyReq { key: b"k".to_vec() }.encode().unwrap(),
    );
    assert_eq!(cross_ns.header.opcode, MtrOp::Err);
    assert_eq!(ErrResp::decode(&cross_ns.payload).unwrap().code, 403);

    root.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: String::from("alice"),
            password: Some(String::from("alice-pw")),
            ns_id: NsId(1),
            perms: PermMask::READ.union(PermMask::WRITE),
        },
    );
    root.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: String::from("bob"),
            password: Some(String::from("bob-pw")),
            ns_id: NsId(1),
            perms: PermMask::READ
                .union(PermMask::WRITE)
                .union(PermMask::ANALYZE)
                .union(PermMask::PERF),
        },
    );

    let mut alice = TestClient::connect(addr);
    alice.auth(1, "alice", "alice-pw").unwrap();
    alice.call_ok(
        MtrOp::Set,
        0,
        &SetReq {
            key: b"hello".to_vec(),
            value: b"world".to_vec(),
            ttl_ms: 60_000,
            pinned: false,
        },
    );
    let get_ok = alice.call_ok(
        MtrOp::Get,
        0,
        &KeyReq {
            key: b"hello".to_vec(),
        },
    );
    assert_eq!(
        ValueResp::decode(&get_ok.payload).unwrap().value.as_deref(),
        Some(b"world".as_slice())
    );

    let denied_analyze = alice.call_err(
        MtrOp::Get,
        FLAG_ANALYZE,
        &KeyReq {
            key: b"hello".to_vec(),
        },
    );
    assert_eq!(denied_analyze.code, 403);

    let denied_perf = alice.call_err(
        MtrOp::Get,
        FLAG_PERF,
        &KeyReq {
            key: b"hello".to_vec(),
        },
    );
    assert_eq!(denied_perf.code, 403);

    let denied_queue = alice.call_err(
        MtrOp::QEnqueue,
        0,
        &QEnqueueReq {
            queue: String::from("q1"),
            dedup_key: None,
            priority: JobPriority::Normal,
            delay_ms: 0,
            max_retries: 1,
            payload: b"job".to_vec(),
        },
    );
    assert_eq!(denied_queue.code, 403);

    let mut bob = TestClient::connect(addr);
    bob.auth(1, "bob", "bob-pw").unwrap();

    let shallow_frame = bob.call_ok(
        MtrOp::Get,
        FLAG_ANALYZE,
        &KeyReq {
            key: b"hello".to_vec(),
        },
    );
    let shallow_resp = ValueResp::decode(&shallow_frame.payload).unwrap();
    assert_eq!(shallow_resp.value.as_deref(), Some(b"world".as_slice()));
    let shallow_report =
        AnalyzeReport::decode(shallow_resp.analyze_bytes.as_deref().unwrap()).unwrap();
    assert!(!shallow_report.mode_perf);
    assert_eq!(shallow_report.pmu_mode, PmuMode::Disabled);
    assert!(shallow_report.simd_probe_steps >= 1);

    let perf_frame = bob.call_ok(
        MtrOp::Get,
        FLAG_PERF,
        &KeyReq {
            key: b"hello".to_vec(),
        },
    );
    let perf_resp = ValueResp::decode(&perf_frame.payload).unwrap();
    let perf_report = AnalyzeReport::decode(perf_resp.analyze_bytes.as_deref().unwrap()).unwrap();
    assert!(perf_report.mode_perf);
    assert_ne!(perf_report.pmu_mode, PmuMode::Disabled);

    let prom = http_get(metrics_addr, "/metrics");
    assert!(prom.starts_with("HTTP/1.1 200 OK"));
    assert!(prom.contains("metatron_kv_ops_total"));
    assert!(prom.contains("metatron_errors_total"));

    let json_http = http_get(metrics_addr, "/metrics.json");
    assert!(json_http.starts_with("HTTP/1.1 200 OK"));
    let body = json_http.split("\r\n\r\n").nth(1).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(parsed["kv_ops_total"].as_u64().unwrap() >= 4);
    assert!(parsed["errors_total"].as_u64().unwrap() >= 4);

    let status_ctl = ctl_call(server.uds_path(), CtlOp::Status, Vec::new());
    assert_eq!(status_ctl.header.status, 200);
    let status_json: serde_json::Value = serde_json::from_slice(&status_ctl.payload).unwrap();
    assert_eq!(status_json["cores"].as_u64().unwrap(), 2);
    assert_eq!(status_json["namespaces"].as_u64().unwrap(), 2);

    let ns_list_ctl = ctl_call(server.uds_path(), CtlOp::NsList, Vec::new());
    assert_eq!(ns_list_ctl.header.status, 200);
    let ns_list = NsListResp::decode(&ns_list_ctl.payload).unwrap();
    assert_eq!(ns_list.namespaces.len(), 2);

    let slow_ctl = ctl_call(server.uds_path(), CtlOp::SlowLog, Vec::new());
    assert_eq!(slow_ctl.header.status, 200);
    let slow_entries: Vec<serde_json::Value> = serde_json::from_slice(&slow_ctl.payload).unwrap();
    assert!(!slow_entries.is_empty());

    server.shutdown();
}

#[test]
fn kv_atomic_quota_and_queue_synergy() {
    let dir = TestDir::new("synergy");
    let server = MetatronServer::start_for_test(dir.config(false), 2).unwrap();
    let addr = server.listen_addr();

    let mut root = TestClient::connect(addr);
    root.auth(0, "root", "root-secret").unwrap();

    root.call_ok(
        MtrOp::NsCreate,
        0,
        &NsCreateReq::standalone(NamespaceSpec {
            ns_id: NsId(2),
            name: String::from("app"),
            mode: NamespaceMode::Ephemeral,
            ram_limit_bytes: 32 * 1024 * 1024,
            default_ttl_ms: 60_000,
        }),
    );
    root.call_ok(
        MtrOp::NsCreate,
        0,
        &NsCreateReq::standalone(NamespaceSpec {
            ns_id: NsId(3),
            name: String::from("tiny"),
            mode: NamespaceMode::Ephemeral,
            ram_limit_bytes: 1024,
            default_ttl_ms: 60_000,
        }),
    );
    root.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: String::from("root"),
            password: None,
            ns_id: NsId(2),
            perms: PermMask::ALL,
        },
    );
    root.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: String::from("root"),
            password: None,
            ns_id: NsId(3),
            perms: PermMask::ALL,
        },
    );

    let mut c = TestClient::connect(addr);
    c.auth(2, "root", "root-secret").unwrap();

    let mset_payload = MSetReq {
        items: vec![
            SetReq {
                key: b"k1".to_vec(),
                value: b"v1".to_vec(),
                ttl_ms: 60_000,
                pinned: false,
            },
            SetReq {
                key: b"k2".to_vec(),
                value: b"v2".to_vec(),
                ttl_ms: 60_000,
                pinned: false,
            },
            SetReq {
                key: b"k3".to_vec(),
                value: b"v3".to_vec(),
                ttl_ms: 60_000,
                pinned: false,
            },
        ],
    }
    .encode()
    .unwrap();
    c.send_chunked_ok(MtrOp::MSet, FLAG_CRC32C, &mset_payload, 24);

    let mget_frame = c.call_ok(
        MtrOp::MGet,
        0,
        &MGetReq {
            keys: vec![
                b"k3".to_vec(),
                b"missing".to_vec(),
                b"k1".to_vec(),
                b"k2".to_vec(),
            ],
        },
    );
    let mget = MGetResp::decode(&mget_frame.payload).unwrap();
    assert_eq!(
        mget.values,
        vec![
            Some(b"v3".to_vec()),
            None,
            Some(b"v1".to_vec()),
            Some(b"v2".to_vec()),
        ]
    );

    let cas_fail = CasResp::decode(
        &c.call_ok(
            MtrOp::Cas,
            0,
            &CasReq {
                key: b"k1".to_vec(),
                expected: Some(b"wrong".to_vec()),
                new_value: b"v1-next".to_vec(),
                ttl_ms: 60_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert!(!cas_fail.swapped);

    let cas_ok = CasResp::decode(
        &c.call_ok(
            MtrOp::Cas,
            0,
            &CasReq {
                key: b"k1".to_vec(),
                expected: Some(b"v1".to_vec()),
                new_value: b"v1-next".to_vec(),
                ttl_ms: 60_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert!(cas_ok.swapped);

    let inc1 = IncrResp::decode(
        &c.call_ok(
            MtrOp::Incr,
            0,
            &IncrReq {
                key: b"counter".to_vec(),
                delta: 10,
                ttl_ms: 60_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(inc1.value, 10);
    let inc2 = IncrResp::decode(
        &c.call_ok(
            MtrOp::Incr,
            0,
            &IncrReq {
                key: b"counter".to_vec(),
                delta: -3,
                ttl_ms: 0,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(inc2.value, 7);

    c.call_ok(
        MtrOp::Touch,
        0,
        &TouchReq {
            key: b"counter".to_vec(),
            ttl_ms: 120_000,
        },
    );
    let ttl = TtlResp::decode(
        &c.call_ok(
            MtrOp::Ttl,
            0,
            &KeyReq {
                key: b"counter".to_vec(),
            },
        )
        .payload,
    )
    .unwrap();
    assert!(ttl.ttl_ms > 0);

    for i in 0..3 {
        let rl = RateLimitResp::decode(
            &c.call_ok(
                MtrOp::RateLimit,
                0,
                &RateLimitReq {
                    key: b"rl:ip".to_vec(),
                    limit: 2,
                    window_ms: 60_000,
                    cost: 1,
                },
            )
            .payload,
        )
        .unwrap();
        if i < 2 {
            assert!(rl.allowed);
        } else {
            assert!(!rl.allowed);
            assert!(rl.retry_after_ms > 0);
        }
    }

    let lease = LeaseResp::decode(
        &c.call_ok(
            MtrOp::LeaseAcquire,
            0,
            &LeaseAcquireReq {
                key: b"leader".to_vec(),
                owner: b"node-1".to_vec(),
                ttl_ms: 30_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert!(lease.acquired);
    assert!(lease.fencing_token > 0);

    let renew_bad = c.call_err(
        MtrOp::LeaseRenew,
        0,
        &LeaseRenewReq {
            key: b"leader".to_vec(),
            owner: b"node-1".to_vec(),
            fencing_token: lease.fencing_token + 99,
            ttl_ms: 30_000,
        },
    );
    assert_eq!(renew_bad.code, 409);

    let renew_ok = LeaseResp::decode(
        &c.call_ok(
            MtrOp::LeaseRenew,
            0,
            &LeaseRenewReq {
                key: b"leader".to_vec(),
                owner: b"node-1".to_vec(),
                fencing_token: lease.fencing_token,
                ttl_ms: 30_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert!(renew_ok.acquired);

    let rel_ok = BoolResp::decode(
        &c.call_ok(
            MtrOp::LeaseRelease,
            0,
            &LeaseReleaseReq {
                key: b"leader".to_vec(),
                owner: b"node-1".to_vec(),
                fencing_token: lease.fencing_token,
            },
        )
        .payload,
    )
    .unwrap();
    assert!(rel_ok.ok);

    c.call_ok(
        MtrOp::HSet,
        0,
        &HSetReq {
            key: b"user:1".to_vec(),
            field: b"role".to_vec(),
            value: b"admin".to_vec(),
            ttl_ms: 60_000,
        },
    );
    let hval = ValueResp::decode(
        &c.call_ok(
            MtrOp::HGet,
            0,
            &HGetReq {
                key: b"user:1".to_vec(),
                field: b"role".to_vec(),
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(hval.value.as_deref(), Some(b"admin".as_slice()));
    c.call_ok(
        MtrOp::HDel,
        0,
        &HDelReq {
            key: b"user:1".to_vec(),
            field: b"role".to_vec(),
        },
    );

    c.call_ok(
        MtrOp::ZAdd,
        0,
        &ZAddReq {
            key: b"lb".to_vec(),
            score: 20.0,
            member: b"p2".to_vec(),
            ttl_ms: 60_000,
        },
    );
    c.call_ok(
        MtrOp::ZAdd,
        0,
        &ZAddReq {
            key: b"lb".to_vec(),
            score: 10.0,
            member: b"p1".to_vec(),
            ttl_ms: 60_000,
        },
    );
    let zrange = ZRangeResp::decode(
        &c.call_ok(
            MtrOp::ZRange,
            0,
            &ZRangeReq {
                key: b"lb".to_vec(),
                start: 0,
                stop: -1,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(
        zrange.items,
        vec![(b"p1".to_vec(), 10.0), (b"p2".to_vec(), 20.0)]
    );
    c.call_ok(
        MtrOp::ZRem,
        0,
        &ZRemReq {
            key: b"lb".to_vec(),
            member: b"p1".to_vec(),
        },
    );

    let bs1 = BoolResp::decode(
        &c.call_ok(
            MtrOp::BitSet,
            0,
            &metatron_wire::BitSetReq {
                key: b"dau:d1".to_vec(),
                bit_offset: 5,
                value: true,
                ttl_ms: 60_000,
                pinned: false,
            },
        )
        .payload,
    )
    .unwrap();
    assert!(!bs1.ok);
    c.call_ok(
        MtrOp::BitSet,
        0,
        &metatron_wire::BitSetReq {
            key: b"dau:d1".to_vec(),
            bit_offset: 130,
            value: true,
            ttl_ms: 60_000,
            pinned: false,
        },
    );
    let bg = BoolResp::decode(
        &c.call_ok(
            MtrOp::BitGet,
            0,
            &metatron_wire::BitGetReq {
                key: b"dau:d1".to_vec(),
                bit_offset: 130,
            },
        )
        .payload,
    )
    .unwrap();
    assert!(bg.ok);
    let bcnt = metatron_wire::BitCountResp::decode(
        &c.call_ok(
            MtrOp::BitCount,
            0,
            &metatron_wire::BitCountReq {
                key: b"dau:d1".to_vec(),
                start_byte: 0,
                end_byte: -1,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(bcnt.count, 2);
    let bpos = metatron_wire::BitPosResp::decode(
        &c.call_ok(
            MtrOp::BitPos,
            0,
            &metatron_wire::BitPosReq {
                key: b"dau:d1".to_vec(),
                bit: true,
                start_byte: 0,
                end_byte: -1,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(bpos.pos, 5);

    let bmask = metatron_wire::BitMaskResp::decode(
        &c.call_ok(
            MtrOp::BitMask,
            0,
            &metatron_wire::BitMaskReq {
                key: b"dau:d2".to_vec(),
                byte_offset: 0,
                op: metatron_core::BitOpKind::Or,
                mask: vec![0x20, 0x01],
                ttl_ms: 60_000,
                pinned: false,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(bmask.current, vec![0x20, 0x01]);
    assert_eq!(bmask.popcount, 2);

    let bop = metatron_wire::BitOpResp::decode(
        &c.call_ok(
            MtrOp::BitOp,
            0,
            &metatron_wire::BitOpReq {
                op: metatron_core::BitOpKind::And,
                dst_key: b"dau:both".to_vec(),
                src_keys: vec![b"dau:d1".to_vec(), b"dau:d2".to_vec()],
                ttl_ms: 60_000,
                pinned: false,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(bop.popcount, 1);
    let both_pos = metatron_wire::BitPosResp::decode(
        &c.call_ok(
            MtrOp::BitPos,
            0,
            &metatron_wire::BitPosReq {
                key: b"dau:both".to_vec(),
                bit: true,
                start_byte: 0,
                end_byte: -1,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(both_pos.pos, 5);

    let mut tiny = TestClient::connect(addr);
    tiny.auth(3, "root", "root-secret").unwrap();
    let quota_err = tiny.call_err(
        MtrOp::Set,
        0,
        &SetReq {
            key: b"big".to_vec(),
            value: vec![b'x'; 4096],
            ttl_ms: 60_000,
            pinned: false,
        },
    );
    assert_eq!(quota_err.code, 429);

    let ns2_stats =
        NsStatsResp::decode(&c.call_raw(MtrOp::NsStats, 0, 2, Vec::new()).payload).unwrap();
    assert!(ns2_stats.key_count >= 3);

    for (prio, body) in [
        (JobPriority::Low, b"low-job".as_slice()),
        (JobPriority::Normal, b"normal-job".as_slice()),
        (JobPriority::High, b"high-job".as_slice()),
    ] {
        c.call_ok(
            MtrOp::QEnqueue,
            0,
            &QEnqueueReq {
                queue: String::from("jobs"),
                dedup_key: None,
                priority: prio,
                delay_ms: 0,
                max_retries: 0,
                payload: body.to_vec(),
            },
        );
    }

    let j1 = QLeaseJobResp::decode(
        &c.call_ok(
            MtrOp::QLeaseJob,
            0,
            &QLeaseJobReq {
                queue: String::from("jobs"),
                visibility_ms: 30_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(j1.payload, b"high-job");
    let j2 = QLeaseJobResp::decode(
        &c.call_ok(
            MtrOp::QLeaseJob,
            0,
            &QLeaseJobReq {
                queue: String::from("jobs"),
                visibility_ms: 30_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(j2.payload, b"normal-job");
    let j3 = QLeaseJobResp::decode(
        &c.call_ok(
            MtrOp::QLeaseJob,
            0,
            &QLeaseJobReq {
                queue: String::from("jobs"),
                visibility_ms: 30_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(j3.payload, b"low-job");

    let zombie_err = c.call_err(
        MtrOp::QAck,
        0,
        &QAckReq {
            queue: String::from("jobs"),
            job_id: j1.job_id.unwrap(),
            fencing_token: j1.fencing_token + 42,
            result: None,
            result_ttl_ms: 0,
        },
    );
    assert_eq!(zombie_err.code, 409);

    c.call_ok(
        MtrOp::QAck,
        0,
        &QAckReq {
            queue: String::from("jobs"),
            job_id: j1.job_id.unwrap(),
            fencing_token: j1.fencing_token,
            result: None,
            result_ttl_ms: 0,
        },
    );
    c.call_ok(
        MtrOp::QNack,
        0,
        &QNackReq {
            queue: String::from("jobs"),
            job_id: j2.job_id.unwrap(),
            fencing_token: j2.fencing_token,
            requeue_delay_ms: 0,
        },
    );
    let dlq = QDlqPeekResp::decode(
        &c.call_ok(
            MtrOp::QDlqPeek,
            0,
            &QDlqPeekReq {
                queue: String::from("jobs"),
                limit: 10,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(dlq.items.len(), 1);
    assert_eq!(dlq.items[0].job_id, j2.job_id.unwrap());

    c.call_ok(
        MtrOp::QDlqRequeue,
        0,
        &QDlqRequeueReq {
            queue: String::from("jobs"),
            job_id: j2.job_id.unwrap(),
        },
    );
    let qstats = QStatsResp::decode(
        &c.call_ok(
            MtrOp::QStats,
            0,
            &QStatsReq {
                queue: String::from("jobs"),
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(qstats.dlq, 0);
    assert_eq!(qstats.ready_normal, 1);
    assert_eq!(qstats.inflight, 1);

    c.call_ok(
        MtrOp::QAck,
        0,
        &QAckReq {
            queue: String::from("jobs"),
            job_id: j3.job_id.unwrap(),
            fencing_token: j3.fencing_token,
            result: None,
            result_ttl_ms: 0,
        },
    );

    let dedup_enq = QEnqueueResp::decode(
        &c.call_ok(
            MtrOp::QEnqueue,
            0,
            &QEnqueueReq {
                queue: String::from("dedup-q"),
                dedup_key: Some(b"req-42".to_vec()),
                priority: JobPriority::High,
                delay_ms: 0,
                max_retries: 1,
                payload: b"compute-42".to_vec(),
            },
        )
        .payload,
    )
    .unwrap();
    assert!(!dedup_enq.dedup_cache_hit);

    let dedup_leased = QLeaseJobResp::decode(
        &c.call_ok(
            MtrOp::QLeaseJob,
            0,
            &QLeaseJobReq {
                queue: String::from("dedup-q"),
                visibility_ms: 30_000,
            },
        )
        .payload,
    )
    .unwrap();
    let ack_cached = QAckResp::decode(
        &c.call_ok(
            MtrOp::QAck,
            0,
            &QAckReq {
                queue: String::from("dedup-q"),
                job_id: dedup_leased.job_id.unwrap(),
                fencing_token: dedup_leased.fencing_token,
                result: Some(b"answer-42".to_vec()),
                result_ttl_ms: 60_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert!(ack_cached.ok);
    assert!(!ack_cached.cache_skipped_pressure);

    let dedup_hit_frame = c.call_ok(
        MtrOp::QEnqueue,
        0,
        &QEnqueueReq {
            queue: String::from("dedup-q"),
            dedup_key: Some(b"req-42".to_vec()),
            priority: JobPriority::High,
            delay_ms: 0,
            max_retries: 1,
            payload: b"compute-42".to_vec(),
        },
    );
    assert_ne!(dedup_hit_frame.header.flags & FLAG_DEDUP_CACHE_HIT, 0);
    let dedup_hit = QEnqueueResp::decode(&dedup_hit_frame.payload).unwrap();
    assert!(dedup_hit.dedup_cache_hit);
    assert_eq!(dedup_hit.job_id, JobId(0));
    assert_eq!(
        dedup_hit.cached_result.as_deref(),
        Some(b"answer-42".as_slice())
    );

    server.pressure().apply_sample(95, 100);
    assert!(!server.pressure().cache_admit());

    let pressure_kv = c.call_err(
        MtrOp::Set,
        0,
        &SetReq {
            key: b"ephemeral-under-pressure".to_vec(),
            value: b"nope".to_vec(),
            ttl_ms: 60_000,
            pinned: false,
        },
    );
    assert_eq!(pressure_kv.code, 503);

    let p_enq = QEnqueueResp::decode(
        &c.call_ok(
            MtrOp::QEnqueue,
            0,
            &QEnqueueReq {
                queue: String::from("pressure-q"),
                dedup_key: Some(b"req-pressure".to_vec()),
                priority: JobPriority::High,
                delay_ms: 0,
                max_retries: 1,
                payload: b"critical-job".to_vec(),
            },
        )
        .payload,
    )
    .unwrap();
    assert!(!p_enq.dedup_cache_hit);

    let p_leased = QLeaseJobResp::decode(
        &c.call_ok(
            MtrOp::QLeaseJob,
            0,
            &QLeaseJobReq {
                queue: String::from("pressure-q"),
                visibility_ms: 30_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(p_leased.payload, b"critical-job");

    let p_ack_frame = c.call_ok(
        MtrOp::QAck,
        0,
        &QAckReq {
            queue: String::from("pressure-q"),
            job_id: p_leased.job_id.unwrap(),
            fencing_token: p_leased.fencing_token,
            result: Some(b"done-under-pressure".to_vec()),
            result_ttl_ms: 60_000,
        },
    );
    assert_ne!(p_ack_frame.header.flags & FLAG_CACHE_SKIPPED_PRESSURE, 0);
    let p_ack = QAckResp::decode(&p_ack_frame.payload).unwrap();
    assert!(p_ack.ok);
    assert!(p_ack.cache_skipped_pressure);

    server.shutdown();
}

#[test]
fn backup_restore_and_wal_restart() {
    let dir1 = TestDir::new("wal-primary");
    let cfg1 = dir1.config(false);
    let backup_file = dir1.0.join("snap.mtrb");

    let server1 = MetatronServer::start_for_test(cfg1.clone(), 2).unwrap();
    let addr1 = server1.listen_addr();

    let mut root1 = TestClient::connect(addr1);
    root1.auth(0, "root", "root-secret").unwrap();
    root1.call_ok(
        MtrOp::NsCreate,
        0,
        &NsCreateReq::standalone(NamespaceSpec {
            ns_id: NsId(10),
            name: String::from("orders"),
            mode: NamespaceMode::Durable,
            ram_limit_bytes: 32 * 1024 * 1024,
            default_ttl_ms: 600_000,
        }),
    );
    root1.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: String::from("root"),
            password: None,
            ns_id: NsId(10),
            perms: PermMask::ALL,
        },
    );

    let mut c10 = TestClient::connect(addr1);
    c10.auth(10, "root", "root-secret").unwrap();
    for i in 0..8 {
        c10.call_ok(
            MtrOp::Set,
            0,
            &SetReq {
                key: format!("order:{i}").into_bytes(),
                value: format!("val:{i}").into_bytes(),
                ttl_ms: 0,
                pinned: true,
            },
        );
    }
    c10.call_ok(
        MtrOp::HSet,
        0,
        &HSetReq {
            key: b"meta".to_vec(),
            field: b"region".to_vec(),
            value: b"us-west".to_vec(),
            ttl_ms: 600_000,
        },
    );
    c10.call_ok(
        MtrOp::ZAdd,
        0,
        &ZAddReq {
            key: b"scores".to_vec(),
            score: 42.5,
            member: b"item-a".to_vec(),
            ttl_ms: 600_000,
        },
    );
    c10.call_ok(
        MtrOp::BitMask,
        0,
        &metatron_wire::BitMaskReq {
            key: b"flags:orders".to_vec(),
            byte_offset: 0,
            op: metatron_core::BitOpKind::Or,
            mask: vec![0xA5, 0x03],
            ttl_ms: 0,
            pinned: true,
        },
    );
    c10.call_ok(
        MtrOp::QEnqueue,
        0,
        &QEnqueueReq {
            queue: String::from("fulfill"),
            dedup_key: Some(b"ord-99".to_vec()),
            priority: JobPriority::High,
            delay_ms: 0,
            max_retries: 2,
            payload: b"ship-order-99".to_vec(),
        },
    );

    let bkp_frame = root1.call_ok(
        MtrOp::BackupRun,
        0,
        &BackupRunReq {
            name: String::from("snap"),
            target: backup_file.to_string_lossy().into_owned(),
            ns_id: Some(NsId(10)),
        },
    );
    let summary: BackupSummary = serde_json::from_slice(&bkp_frame.payload).unwrap();
    assert!(summary.chunks >= 1);
    assert!(summary.raw_bytes > 0);
    assert!(backup_file.exists());

    let shutdown_resp = ctl_call(server1.uds_path(), CtlOp::Shutdown, Vec::new());
    assert_eq!(shutdown_resp.header.status, 200);
    assert!(server1.is_stopping());
    server1.shutdown();

    let server1_restarted = MetatronServer::start_for_test(cfg1, 2).unwrap();
    let mut c10_restarted = TestClient::connect(server1_restarted.listen_addr());
    c10_restarted.auth(10, "root", "root-secret").unwrap();
    for i in 0..8 {
        let v = ValueResp::decode(
            &c10_restarted
                .call_ok(
                    MtrOp::Get,
                    0,
                    &KeyReq {
                        key: format!("order:{i}").into_bytes(),
                    },
                )
                .payload,
        )
        .unwrap();
        assert_eq!(v.value, Some(format!("val:{i}").into_bytes()));
    }
    let h_after = ValueResp::decode(
        &c10_restarted
            .call_ok(
                MtrOp::HGet,
                0,
                &HGetReq {
                    key: b"meta".to_vec(),
                    field: b"region".to_vec(),
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(h_after.value.as_deref(), Some(b"us-west".as_slice()));
    let z_after = ZRangeResp::decode(
        &c10_restarted
            .call_ok(
                MtrOp::ZRange,
                0,
                &ZRangeReq {
                    key: b"scores".to_vec(),
                    start: 0,
                    stop: -1,
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(z_after.items, vec![(b"item-a".to_vec(), 42.5)]);
    let bm_after = metatron_wire::BitCountResp::decode(
        &c10_restarted
            .call_ok(
                MtrOp::BitCount,
                0,
                &metatron_wire::BitCountReq {
                    key: b"flags:orders".to_vec(),
                    start_byte: 0,
                    end_byte: -1,
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(bm_after.count, 6);
    let q_after = QLeaseJobResp::decode(
        &c10_restarted
            .call_ok(
                MtrOp::QLeaseJob,
                0,
                &QLeaseJobReq {
                    queue: String::from("fulfill"),
                    visibility_ms: 30_000,
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(q_after.payload, b"ship-order-99");

    let mut root1b = TestClient::connect(server1_restarted.listen_addr());
    root1b.auth(0, "root", "root-secret").unwrap();
    root1b.call_ok(MtrOp::NsDrop, 0, &NsDropReq { ns_id: NsId(10) });
    server1_restarted.shutdown();

    let dir2 = TestDir::new("restore-fresh");
    let server2 = MetatronServer::start_for_test(dir2.config(false), 3).unwrap();
    let addr2 = server2.listen_addr();

    let mut root2 = TestClient::connect(addr2);
    root2.auth(0, "root", "root-secret").unwrap();
    root2.call_ok(
        MtrOp::RestoreRun,
        0,
        &RestoreRunReq {
            source: backup_file.to_string_lossy().into_owned(),
            ns_id: Some(NsId(10)),
        },
    );
    root2.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: String::from("root"),
            password: None,
            ns_id: NsId(10),
            perms: PermMask::ALL,
        },
    );

    let mut c2 = TestClient::connect(addr2);
    c2.auth(10, "root", "root-secret").unwrap();
    for i in 0..8 {
        let v = ValueResp::decode(
            &c2.call_ok(
                MtrOp::Get,
                0,
                &KeyReq {
                    key: format!("order:{i}").into_bytes(),
                },
            )
            .payload,
        )
        .unwrap();
        assert_eq!(v.value, Some(format!("val:{i}").into_bytes()));
    }
    let h_restored = ValueResp::decode(
        &c2.call_ok(
            MtrOp::HGet,
            0,
            &HGetReq {
                key: b"meta".to_vec(),
                field: b"region".to_vec(),
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(h_restored.value.as_deref(), Some(b"us-west".as_slice()));
    let z_restored = ZRangeResp::decode(
        &c2.call_ok(
            MtrOp::ZRange,
            0,
            &ZRangeReq {
                key: b"scores".to_vec(),
                start: 0,
                stop: -1,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(z_restored.items, vec![(b"item-a".to_vec(), 42.5)]);
    let q_restored = QLeaseJobResp::decode(
        &c2.call_ok(
            MtrOp::QLeaseJob,
            0,
            &QLeaseJobReq {
                queue: String::from("fulfill"),
                visibility_ms: 30_000,
            },
        )
        .payload,
    )
    .unwrap();
    assert_eq!(q_restored.payload, b"ship-order-99");

    server2.shutdown();
}

fn alloc_free_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn three_node_cluster_rbac_sync_ephemeral_slots_and_durable_failover() {
    let dir1 = TestDir::new("cluster-n1");
    let dir2 = TestDir::new("cluster-n2");
    let dir3 = TestDir::new("cluster-n3");

    let p1 = alloc_free_local_port();
    let p2 = alloc_free_local_port();
    let p3 = alloc_free_local_port();

    let peers = vec![
        ClusterPeerConfig {
            node_id: 1,
            peer_addr: format!("127.0.0.1:{p1}"),
        },
        ClusterPeerConfig {
            node_id: 2,
            peer_addr: format!("127.0.0.1:{p2}"),
        },
        ClusterPeerConfig {
            node_id: 3,
            peer_addr: format!("127.0.0.1:{p3}"),
        },
    ];

    let make_cfg = |dir: &TestDir, node_id: u16, peer_port: u16| {
        let mut cfg = dir.config(false);
        cfg.node_id = node_id;
        cfg.cluster.enabled = true;
        cfg.cluster.peer_addr = format!("127.0.0.1:{peer_port}");
        cfg.cluster.peers = peers.clone();
        cfg.cluster.heartbeat_ms = 30;
        cfg.cluster.election_timeout_min_ms = 120;
        cfg.cluster.election_timeout_max_ms = 240;
        cfg
    };

    let s1 = MetatronServer::start_for_test(make_cfg(&dir1, 1, p1), 2).unwrap();
    let s2 = MetatronServer::start_for_test(make_cfg(&dir2, 2, p2), 2).unwrap();
    let s3 = MetatronServer::start_for_test(make_cfg(&dir3, 3, p3), 2).unwrap();

    let addrs = [
        (1u32, s1.listen_addr()),
        (2u32, s2.listen_addr()),
        (3u32, s3.listen_addr()),
    ];

    // Wait until a Raft leader is elected and all 3 nodes are registered & alive
    let mut leader_id = 0u32;
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    while std::time::Instant::now() < deadline {
        for &(nid, addr) in &addrs {
            let mut c = TestClient::connect(addr);
            if c.auth(0, "root", "root-secret").is_err() {
                continue;
            }
            let f = c.call_raw(MtrOp::ClusterStatus, 0, 0, Vec::new());
            if f.header.opcode == MtrOp::Ok
                && let Ok(st) = ClusterStatusResp::decode(&f.payload)
                && st.raft_role == "Leader"
                && st.nodes.iter().filter(|n| n.alive).count() == 3
            {
                leader_id = nid;
                break;
            }
        }
        if leader_id != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_ne!(
        leader_id, 0,
        "3-node cluster must elect a leader and register all 3 nodes"
    );

    let leader_addr = addrs.iter().find(|&&(id, _)| id == leader_id).unwrap().1;
    let follower_addr = addrs.iter().find(|&&(id, _)| id != leader_id).unwrap().1;

    // 1. Metadata write to a follower is rejected with 307 NotLeader
    let mut follower_root = TestClient::connect(follower_addr);
    follower_root.auth(0, "root", "root-secret").unwrap();
    let err_not_leader = follower_root.call_err(
        MtrOp::NsCreate,
        0,
        &NsCreateReq::standalone(NamespaceSpec {
            ns_id: NsId(99),
            name: "should-fail".into(),
            mode: NamespaceMode::Ephemeral,
            ram_limit_bytes: 4 * 1024 * 1024,
            default_ttl_ms: 60_000,
        }),
    );
    assert_eq!(err_not_leader.code, 307);

    // 2. Create Ephemeral cache ns=20 + Durable rf=2 SemiSync ns=21 + centralized user on leader
    let mut leader_root = TestClient::connect(leader_addr);
    leader_root.auth(0, "root", "root-secret").unwrap();
    leader_root.call_ok(
        MtrOp::NsCreate,
        0,
        &NsCreateReq {
            spec: NamespaceSpec {
                ns_id: NsId(20),
                name: "hot-cache".into(),
                mode: NamespaceMode::Ephemeral,
                ram_limit_bytes: 16 * 1024 * 1024,
                default_ttl_ms: 60_000,
            },
            replication_mode: ReplicationMode::None,
            replication_factor: 1,
            durable_partitions: 1,
        },
    );
    leader_root.call_ok(
        MtrOp::NsCreate,
        0,
        &NsCreateReq {
            spec: NamespaceSpec {
                ns_id: NsId(21),
                name: "durable-orders".into(),
                mode: NamespaceMode::Durable,
                ram_limit_bytes: 16 * 1024 * 1024,
                default_ttl_ms: 60_000,
            },
            replication_mode: ReplicationMode::SemiSync,
            replication_factor: 2,
            durable_partitions: 1,
        },
    );
    let app_perms = PermMask::READ.union(PermMask::WRITE).union(PermMask::QUEUE);
    leader_root.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: "svc_app".into(),
            password: Some("app-secret-123".into()),
            ns_id: NsId(20),
            perms: app_perms,
        },
    );
    leader_root.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: "svc_app".into(),
            password: None,
            ns_id: NsId(21),
            perms: app_perms,
        },
    );

    // Wait briefly for followers to apply Raft entries and verify centralized RBAC auth on ALL 3 nodes!
    let auth_deadline = std::time::Instant::now() + Duration::from_secs(3);
    for &(_, addr) in &addrs {
        loop {
            let mut app = TestClient::connect(addr);
            if app.auth(20, "svc_app", "app-secret-123").is_ok()
                && app.auth(21, "svc_app", "app-secret-123").is_ok()
            {
                break;
            }
            assert!(
                std::time::Instant::now() < auth_deadline,
                "centralized RBAC failed to replicate to {addr}"
            );
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    // 3. Ephemeral Cache (RF=1): verify ClusterSlots + Moved (301) redirect on non-owner node
    let slots_frame = leader_root.call_raw(MtrOp::ClusterSlots, 0, 0, Vec::new());
    assert_eq!(slots_frame.header.opcode, MtrOp::Ok);
    let slots = ClusterSlotsResp::decode(&slots_frame.payload).unwrap();
    assert_eq!(slots.slot_owners.len(), 1024);
    let cache_key = b"session:user:42";
    let slot = route_key_slot(NsId(20), cache_key);
    let owner_node = slots.slot_owners[slot as usize];
    let owner_addr = addrs.iter().find(|&&(id, _)| id == owner_node).unwrap().1;
    let non_owner_addr = addrs.iter().find(|&&(id, _)| id != owner_node).unwrap().1;

    let mut wrong_cache_client = TestClient::connect(non_owner_addr);
    wrong_cache_client
        .auth(20, "svc_app", "app-secret-123")
        .unwrap();
    let moved_err = wrong_cache_client.call_err(
        MtrOp::Set,
        0,
        &SetReq {
            key: cache_key.to_vec(),
            value: b"cached-v1".to_vec(),
            ttl_ms: 60_000,
            pinned: false,
        },
    );
    assert_eq!(moved_err.code, 301);

    let mut owner_cache_client = TestClient::connect(owner_addr);
    owner_cache_client
        .auth(20, "svc_app", "app-secret-123")
        .unwrap();
    owner_cache_client.call_ok(
        MtrOp::Set,
        0,
        &SetReq {
            key: cache_key.to_vec(),
            value: b"cached-v1".to_vec(),
            ttl_ms: 60_000,
            pinned: false,
        },
    );

    // 4. Durable Group (ns=21, RF=2, SemiSync): write KV + Bitmask + Lease + Queue on primary
    let status_frame = leader_root.call_raw(MtrOp::ClusterStatus, 0, 0, Vec::new());
    assert_eq!(status_frame.header.opcode, MtrOp::Ok);
    let status = ClusterStatusResp::decode(&status_frame.payload).unwrap();
    let dg = status
        .durable_groups
        .iter()
        .find(|g| g.ns_id == NsId(21))
        .expect("durable group for ns 21")
        .clone();
    assert_eq!(dg.replica_nodes.len(), 1);
    let prim_id = dg.primary_node;
    let rep_id = dg.replica_nodes[0];
    let prim_addr = addrs.iter().find(|&&(id, _)| id == prim_id).unwrap().1;
    let rep_addr = addrs.iter().find(|&&(id, _)| id == rep_id).unwrap().1;

    let mut prim_client = TestClient::connect(prim_addr);
    prim_client.auth(21, "svc_app", "app-secret-123").unwrap();
    prim_client.call_ok(
        MtrOp::Set,
        0,
        &SetReq {
            key: b"order:100".to_vec(),
            value: b"paid".to_vec(),
            ttl_ms: 60_000,
            pinned: false,
        },
    );
    let bm = BitMaskResp::decode(
        &prim_client
            .call_ok(
                MtrOp::BitMask,
                0,
                &BitMaskReq {
                    key: b"perm:mask".to_vec(),
                    byte_offset: 0,
                    op: BitOpKind::Or,
                    mask: vec![0xF0, 0x0F],
                    ttl_ms: 60_000,
                    pinned: false,
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(bm.popcount, 8);
    let lease1 = LeaseResp::decode(
        &prim_client
            .call_ok(
                MtrOp::LeaseAcquire,
                0,
                &LeaseAcquireReq {
                    key: b"lock:pay".to_vec(),
                    owner: b"w1".to_vec(),
                    ttl_ms: 60_000,
                },
            )
            .payload,
    )
    .unwrap();
    assert!(lease1.acquired);
    let epoch1 = decode_fencing_epoch(lease1.fencing_token);
    assert_eq!(epoch1, dg.term_epoch);

    prim_client.call_ok(
        MtrOp::QEnqueue,
        0,
        &QEnqueueReq {
            queue: "dispatch".into(),
            dedup_key: None,
            priority: JobPriority::High,
            delay_ms: 0,
            max_retries: 2,
            payload: b"ship-100".to_vec(),
        },
    );

    // 5. Verify Replica blocks normal read (Moved 301), allows FLAG_READ_REPLICA read with synced data
    let mut rep_client = TestClient::connect(rep_addr);
    rep_client.auth(21, "svc_app", "app-secret-123").unwrap();
    let rep_moved = rep_client.call_err(
        MtrOp::Get,
        0,
        &KeyReq {
            key: b"order:100".to_vec(),
        },
    );
    assert_eq!(rep_moved.code, 301);

    let rep_val = ValueResp::decode(
        &rep_client
            .call_ok(
                MtrOp::Get,
                FLAG_READ_REPLICA,
                &KeyReq {
                    key: b"order:100".to_vec(),
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(rep_val.value.as_deref(), Some(b"paid".as_slice()));

    let rep_bc = BitCountResp::decode(
        &rep_client
            .call_ok(
                MtrOp::BitCount,
                FLAG_READ_REPLICA,
                &BitCountReq {
                    key: b"perm:mask".to_vec(),
                    start_byte: 0,
                    end_byte: -1,
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(rep_bc.count, 8);

    // Verify ReplStatus reports the active replication group
    let rstat_frame = leader_root.call_raw(MtrOp::ReplStatus, 0, 0, Vec::new());
    assert_eq!(rstat_frame.header.opcode, MtrOp::Ok);
    let rstat = ReplStatusResp::decode(&rstat_frame.payload).unwrap();
    assert!(rstat.groups.iter().any(|g| g.ns_id == NsId(21)));

    // 6. Promote Replica to Primary via Metadata Raft -> old Primary is fenced, new Primary has higher epoch!
    leader_root.call_ok(
        MtrOp::ClusterPromote,
        0,
        &ClusterPromoteReq {
            ns_id: NsId(21),
            partition_id: 0,
            new_primary: rep_id,
            min_epoch: dg.term_epoch,
        },
    );

    // Wait briefly for promotion + ReplFence propagation
    let promo_deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let f = prim_client.call_raw(
            MtrOp::Set,
            0,
            21,
            SetReq {
                key: b"order:stale".to_vec(),
                value: b"blocked".to_vec(),
                ttl_ms: 60_000,
                pinned: false,
            }
            .encode()
            .unwrap(),
        );
        if f.header.opcode == MtrOp::Err {
            let err = ErrResp::decode(&f.payload).unwrap();
            assert!(err.code == 301 || err.code == 307);
            break;
        }
        assert!(
            std::time::Instant::now() < promo_deadline,
            "old primary must be fenced after promote"
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    // Wait briefly for the promoted replica to apply the committed promotion entry
    let mut rep_root = TestClient::connect(rep_addr);
    rep_root.auth(0, "root", "root-secret").unwrap();
    loop {
        let sf = rep_root.call_raw(MtrOp::ClusterStatus, 0, 0, Vec::new());
        if sf.header.opcode == MtrOp::Ok
            && let Ok(st) = ClusterStatusResp::decode(&sf.payload)
            && st
                .durable_groups
                .iter()
                .any(|g| g.ns_id == NsId(21) && g.primary_node == rep_id && g.term_epoch > epoch1)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < promo_deadline,
            "promoted replica must observe new primary epoch"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // New primary serves writes, preserves replicated queue job, and emits strictly higher fencing epoch
    let job = QLeaseJobResp::decode(
        &rep_client
            .call_ok(
                MtrOp::QLeaseJob,
                0,
                &QLeaseJobReq {
                    queue: "dispatch".into(),
                    visibility_ms: 30_000,
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(job.payload, b"ship-100");
    assert!(job.fencing_token > lease1.fencing_token);
    assert!(decode_fencing_epoch(job.fencing_token) > epoch1);

    // 7. Verify 3-partition Durable namespace spreads Primaries across all 3 live nodes + concurrent Group Commit
    leader_root.call_ok(
        MtrOp::NsCreate,
        0,
        &NsCreateReq {
            spec: NamespaceSpec {
                ns_id: NsId(22),
                name: "durable-sharded".into(),
                mode: NamespaceMode::Durable,
                ram_limit_bytes: 16 * 1024 * 1024,
                default_ttl_ms: 60_000,
            },
            replication_mode: ReplicationMode::SemiSync,
            replication_factor: 2,
            durable_partitions: 3,
        },
    );
    leader_root.call_ok(
        MtrOp::UserGrant,
        0,
        &UserGrantReq {
            username: "svc_app".into(),
            password: None,
            ns_id: NsId(22),
            perms: app_perms,
        },
    );
    std::thread::sleep(Duration::from_millis(120));

    let slots_after = ClusterSlotsResp::decode(
        &leader_root
            .call_raw(MtrOp::ClusterSlots, 0, 0, Vec::new())
            .payload,
    )
    .unwrap();
    let ns22_routes: Vec<_> = slots_after
        .durable_routes
        .iter()
        .filter(|r| r.ns_id == NsId(22))
        .collect();
    assert_eq!(ns22_routes.len(), 3);
    let unique_primaries: std::collections::BTreeSet<u32> =
        ns22_routes.iter().map(|r| r.primary_node).collect();
    assert_eq!(
        unique_primaries.len(),
        3,
        "3-partition Durable ns must spread Primaries across all 3 live nodes"
    );

    // Concurrent multi-thread writes exercising WAL Group Commit + parallel batched SemiSync
    let mut workers = Vec::new();
    for tid in 0..4usize {
        let target_addr = rep_addr;
        workers.push(std::thread::spawn(move || {
            let mut c = TestClient::connect(target_addr);
            c.auth(21, "svc_app", "app-secret-123").unwrap();
            for i in 0..8usize {
                c.call_ok(
                    MtrOp::Set,
                    0,
                    &SetReq {
                        key: format!("gc:{tid}:{i}").into_bytes(),
                        value: format!("v:{tid}:{i}").into_bytes(),
                        ttl_ms: 60_000,
                        pinned: false,
                    },
                );
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }
    let gc_val = ValueResp::decode(
        &rep_client
            .call_ok(
                MtrOp::Get,
                0,
                &KeyReq {
                    key: b"gc:3:7".to_vec(),
                },
            )
            .payload,
    )
    .unwrap();
    assert_eq!(gc_val.value.as_deref(), Some(b"v:3:7".as_slice()));

    s1.shutdown();
    s2.shutdown();
    s3.shutdown();
}
