use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use metatron_core::{EntryKind, JobId, JobPriority, NamespaceMode, NamespaceSpec, NsId};
use metatron_engine::{SnapshotItem, SnapshotJobState};
use ring::{digest, hmac};

use crate::{
    ARCHIVE_MAGIC, BackupChunkConfig, S3Config, assemble_archive, backup_to_s3, build_core_chunks,
    decode_chunk_items, get_object, parse_archive, put_object, read_local_backup, restore_from_s3,
    sign_s3_request, write_local_backup,
};

fn sample_items(ns_id: NsId, count: usize, val_len: usize) -> Vec<SnapshotItem> {
    let mut items = vec![SnapshotItem::Namespace(NamespaceSpec {
        ns_id,
        name: format!("ns-{}", ns_id.0),
        mode: NamespaceMode::Durable,
        ram_limit_bytes: 64 * 1024 * 1024,
        default_ttl_ms: 60_000,
    })];
    for i in 0..count {
        let mut val = vec![(i as u8).wrapping_mul(31).wrapping_add(7); val_len];
        for (j, b) in val.iter_mut().enumerate() {
            *b ^= (j as u8).wrapping_mul(13);
        }
        items.push(SnapshotItem::Entry {
            ns_id,
            kind: EntryKind::Kv,
            pinned: i % 2 == 0,
            expire_ms: 0,
            key: format!("key:{}:{i}", ns_id.0).into_bytes(),
            val,
        });
    }
    items.push(SnapshotItem::QueueJob {
        ns_id,
        queue: "jobs".into(),
        job_id: JobId(100 + u64::from(ns_id.0)),
        priority: JobPriority::High,
        state: SnapshotJobState::Ready,
        attempts: 1,
        max_retries: 5,
        timestamp_ms: 0,
        fencing_token: 0,
        dedup_key: Some(b"dedup-1".to_vec()),
        payload: b"job-payload".to_vec(),
    });
    items
}

#[test]
fn chunk_roundtrip_and_crc() {
    let items = sample_items(NsId(1), 16, 128);
    let cfg = BackupChunkConfig {
        chunk_size_bytes: 512,
        chunk_timeout_ms: 5_000,
        zstd_level: 3,
    };
    let chunks = build_core_chunks(2, &items, &cfg).expect("build chunks");
    assert!(chunks.len() > 1);
    for (idx, c) in chunks.iter().enumerate() {
        assert_eq!(c.core_id, 2);
        assert_eq!(c.chunk_seq, idx as u32);
    }

    let mut decoded = Vec::new();
    for c in &chunks {
        decoded.extend(decode_chunk_items(c).expect("decode chunk"));
    }
    assert_eq!(decoded, items);

    let mut tampered = chunks[0].clone();
    tampered.compressed[0] ^= 0xFF;
    assert!(decode_chunk_items(&tampered).is_err());
}

#[test]
fn archive_large_nt_copy_and_integrity() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut rand_bytes = |len: usize| {
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            buf.push(state as u8);
        }
        buf
    };
    let items_c0 = vec![
        SnapshotItem::Entry {
            ns_id: NsId(1),
            kind: EntryKind::Kv,
            pinned: true,
            expire_ms: 0,
            key: b"blob-0".to_vec(),
            val: rand_bytes(12_000),
        },
        SnapshotItem::Entry {
            ns_id: NsId(1),
            kind: EntryKind::Kv,
            pinned: false,
            expire_ms: 0,
            key: b"blob-1".to_vec(),
            val: rand_bytes(12_000),
        },
    ];
    let items_c1 = vec![SnapshotItem::Entry {
        ns_id: NsId(2),
        kind: EntryKind::Kv,
        pinned: true,
        expire_ms: 0,
        key: b"blob-2".to_vec(),
        val: rand_bytes(10_000),
    }];
    let cfg = BackupChunkConfig {
        chunk_size_bytes: 64 * 1024,
        chunk_timeout_ms: 10_000,
        zstd_level: 1,
    };

    let mut chunks = build_core_chunks(0, &items_c0, &cfg).expect("core 0 chunks");
    chunks.extend(build_core_chunks(1, &items_c1, &cfg).expect("core 1 chunks"));
    assert!(chunks.iter().all(|c| c.compressed.len() >= 4096));

    let archive = assemble_archive(&chunks).expect("assemble");
    assert_eq!(&archive[0..4], &ARCHIVE_MAGIC);

    let parsed = parse_archive(&archive).expect("parse");
    assert_eq!(parsed, chunks);
    assert_eq!(decode_chunk_items(&parsed[0]).expect("decode c0"), items_c0);
    assert_eq!(decode_chunk_items(&parsed[1]).expect("decode c1"), items_c1);

    let mut bad_footer = archive.clone();
    let last = bad_footer.len() - 1;
    bad_footer[last] ^= 0x01;
    assert!(parse_archive(&bad_footer).is_err());

    let mut bad_magic = archive;
    bad_magic[0] = b'X';
    assert!(parse_archive(&bad_magic).is_err());
}

#[test]
fn local_backup_and_ns_filter() {
    let items_ns1 = sample_items(NsId(1), 4, 64);
    let items_ns2 = sample_items(NsId(2), 3, 64);
    let by_core = vec![(0, items_ns1.clone()), (1, items_ns2.clone())];
    let cfg = BackupChunkConfig::default();

    let path = std::env::temp_dir().join(format!(
        "metatron-backup-test-{}-{:?}.mtrb",
        std::process::id(),
        thread::current().id()
    ));

    let summary = write_local_backup(&path, &by_core, &cfg).expect("write local");
    assert_eq!(summary.chunks, 2);
    assert!(summary.raw_bytes > 0);
    assert!(summary.archive_bytes > 24);

    let all = read_local_backup(&path, None).expect("read all");
    assert_eq!(all.len(), items_ns1.len() + items_ns2.len());

    let only_ns2 = read_local_backup(&path, Some(NsId(2))).expect("read filtered");
    assert_eq!(only_ns2, items_ns2);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn sigv4_signing_deterministic() {
    let cfg = S3Config {
        endpoint: "http://127.0.0.1:9000".into(),
        bucket: "metatron".into(),
        region: "us-east-1".into(),
        access_key: "AKIAIOSFODNN7EXAMPLE".into(),
        secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
    };
    let h = sign_s3_request(
        &cfg,
        "GET",
        "127.0.0.1:9000",
        "/metatron/backups/snap.mtrb",
        &[],
        1_369_353_600,
    )
    .expect("sign");
    assert_eq!(h.amz_date, "20130524T000000Z");
    assert_eq!(
        h.payload_hash,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(h.authorization.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
    ));
    assert_eq!(h.authorization.rsplit('=').next().unwrap().len(), 64);
}

struct MockS3 {
    endpoint: String,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockS3 {
    fn start(expected_requests: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock s3");
        let addr = listener.local_addr().expect("local addr");
        let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let store_ref = Arc::clone(&store);

        let handle = thread::spawn(move || {
            for _ in 0..expected_requests {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();

                let mut content_len = 0usize;
                let mut host_hdr = String::new();
                let mut auth_header = String::new();
                let mut amz_date = String::new();
                let mut amz_hash = String::new();
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let v = v.trim();
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("host") {
                            host_hdr = v.to_string();
                        } else if k.eq_ignore_ascii_case("authorization") {
                            auth_header = v.to_string();
                        } else if k.eq_ignore_ascii_case("x-amz-date") {
                            amz_date = v.to_string();
                        } else if k.eq_ignore_ascii_case("x-amz-content-sha256") {
                            amz_hash = v.to_string();
                        }
                    }
                }

                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }

                let mut stream = reader.into_inner();
                let sigv4_ok = verify_mock_sigv4(
                    &MockReq {
                        method: &method,
                        path: &path,
                        host: &host_hdr,
                        amz_date: &amz_date,
                        amz_hash: &amz_hash,
                        auth: &auth_header,
                        body: &body,
                    },
                    "test-access",
                    "test-secret",
                    "us-east-1",
                );

                if !sigv4_ok {
                    let _ = stream.write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforbidden",
                    );
                    continue;
                }

                match method.as_str() {
                    "PUT" => {
                        store_ref.lock().unwrap().insert(path, body);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    "GET" => {
                        let found = store_ref.lock().unwrap().get(&path).cloned();
                        match found {
                            Some(data) => {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes());
                                let _ = stream.write_all(&data);
                            }
                            None => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                                );
                            }
                        }
                    }
                    _ => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            }
        });

        Self {
            endpoint: format!("http://{addr}"),
            handle: Some(handle),
        }
    }
}

impl Drop for MockS3 {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn mock_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct MockReq<'a> {
    method: &'a str,
    path: &'a str,
    host: &'a str,
    amz_date: &'a str,
    amz_hash: &'a str,
    auth: &'a str,
    body: &'a [u8],
}

fn verify_mock_sigv4(req: &MockReq<'_>, access_key: &str, secret_key: &str, region: &str) -> bool {
    if req.amz_date.len() != 16 {
        return false;
    }
    let body_hash = mock_hex(digest::digest(&digest::SHA256, req.body).as_ref());
    if body_hash != req.amz_hash {
        return false;
    }
    let date_stamp = &req.amz_date[..8];
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical = format!(
        "{}\n{}\n\nhost:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n\n{signed_headers}\n{}",
        req.method, req.path, req.host, req.amz_hash, req.amz_date, req.amz_hash
    );
    let canonical_hash = mock_hex(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref());
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{canonical_hash}",
        req.amz_date
    );

    let k_date = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, format!("AWS4{secret_key}").as_bytes()),
        date_stamp.as_bytes(),
    );
    let k_region = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, k_date.as_ref()),
        region.as_bytes(),
    );
    let k_service = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k_region.as_ref()), b"s3");
    let k_signing = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, k_service.as_ref()),
        b"aws4_request",
    );
    let sig = mock_hex(
        hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, k_signing.as_ref()),
            sts.as_bytes(),
        )
        .as_ref(),
    );
    let expected = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    );
    req.auth == expected
}

#[test]
fn s3_put_get_and_backup_restore_roundtrip() {
    let mock = MockS3::start(5);
    let s3 = S3Config {
        endpoint: mock.endpoint.clone(),
        bucket: "metatron-backups".into(),
        region: "us-east-1".into(),
        access_key: "test-access".into(),
        secret_key: "test-secret".into(),
    };

    put_object(&s3, "raw/hello.bin", b"metatron-s3-payload").expect("put object");
    let got = get_object(&s3, "raw/hello.bin").expect("get object");
    assert_eq!(got, b"metatron-s3-payload");

    let missing = get_object(&s3, "raw/does-not-exist.bin");
    assert!(missing.is_err());

    let items_c0 = sample_items(NsId(1), 5, 1024);
    let items_c1 = sample_items(NsId(2), 5, 1024);
    let by_core = vec![(0, items_c0.clone()), (1, items_c1.clone())];
    let cfg = BackupChunkConfig {
        chunk_size_bytes: 8 * 1024,
        chunk_timeout_ms: 10_000,
        zstd_level: 3,
    };

    let summary = backup_to_s3(&s3, "snaps/node1.mtrb", &by_core, &cfg).expect("backup to s3");
    assert!(summary.chunks >= 2);
    assert!(summary.archive_bytes > 24);

    let restored = restore_from_s3(&s3, "snaps/node1.mtrb", Some(NsId(1))).expect("restore");
    assert_eq!(restored, items_c0);

    let bad_cfg = S3Config {
        endpoint: "https://invalid.example.com".into(),
        ..s3
    };
    assert!(put_object(&bad_cfg, "k", b"v").is_err());
}
