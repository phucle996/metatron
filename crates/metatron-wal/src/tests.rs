use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use metatron_core::{IoPath, MetatronError, NsId, boot_probe};

use crate::{WAL_HEADER_LEN, WalOp, WalWriter, replay_dir};

fn temp_wal_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("metatron_wal_{tag}_{}_{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp wal dir");
    dir
}

#[test]
fn stage_commit_replay() {
    let dir = temp_wal_dir("stage_commit");
    let probed = boot_probe().io_path;

    let mut w = WalWriter::open(&dir, 0, probed, 4096, 1024 * 1024).expect("open wal");
    assert_eq!(w.staging_capacity(), 4096);
    assert_eq!(w.staging_used(), 0);
    assert!(matches!(w.io_path(), IoPath::IoUring | IoPath::Posix));

    let lsn1 = w.stage(NsId(1), WalOp::KvSet, b"k1=v1").expect("stage 1");
    let lsn2 = w
        .stage(NsId(2), WalOp::QEnqueue, b"job-42")
        .expect("stage 2");
    assert_eq!(lsn1, 1);
    assert_eq!(lsn2, 2);
    assert_eq!(w.staging_used(), 2 * WAL_HEADER_LEN + 5 + 6);
    assert_eq!(w.last_lsn(), 2);

    let committed = w.commit().expect("commit");
    assert_eq!(committed, 2);
    assert_eq!(w.staging_used(), 0);

    let lsn3 = w
        .append_and_commit(NsId(1), WalOp::NsSpec, b"spec")
        .expect("append_and_commit");
    assert_eq!(lsn3, 3);
    drop(w);

    let (max_lsn, recs) = replay_dir(&dir).expect("replay");
    assert_eq!(max_lsn, 3);
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0].op, WalOp::KvSet);
    assert_eq!(recs[0].ns_id, NsId(1));
    assert_eq!(recs[0].payload, b"k1=v1");
    assert_eq!(recs[1].op, WalOp::QEnqueue);
    assert_eq!(recs[2].op, WalOp::NsSpec);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn auto_flush_and_reopen() {
    let dir = temp_wal_dir("auto_flush");
    let mut w = WalWriter::open(&dir, 3, IoPath::Posix, 64, 1024 * 1024).expect("open");
    assert_eq!(w.io_path(), IoPath::Posix);

    let l1 = w
        .stage(NsId(1), WalOp::KvSet, &[b'a'; 20])
        .expect("stage 1");
    assert_eq!(l1, 1);
    assert_eq!(w.staging_used(), 44);

    let l2 = w
        .stage(NsId(1), WalOp::KvDel, &[b'b'; 20])
        .expect("stage 2");
    assert_eq!(l2, 2);
    assert_eq!(w.staging_used(), 44);
    w.commit().expect("commit");
    drop(w);

    let mut w2 = WalWriter::open(&dir, 3, IoPath::Posix, 4096, 1024 * 1024).expect("reopen");
    assert_eq!(w2.last_lsn(), 2);
    let l3 = w2
        .append_and_commit(NsId(1), WalOp::Lease, b"l3")
        .expect("append 3");
    assert_eq!(l3, 3);
    drop(w2);

    let (max_lsn, recs) = replay_dir(&dir).expect("replay");
    assert_eq!(max_lsn, 3);
    assert_eq!(recs.len(), 3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn torn_tail_and_mid_corruption() {
    let dir = temp_wal_dir("corruption");
    let mut w = WalWriter::open(&dir, 0, IoPath::Posix, 4096, 1024 * 1024).expect("open");
    w.append_and_commit(NsId(1), WalOp::KvSet, b"rec1")
        .expect("r1");
    w.append_and_commit(NsId(1), WalOp::KvSet, b"rec2")
        .expect("r2");
    let seg1 = w.core_dir().join("wal_c00_00000001.log");
    drop(w);

    {
        let mut f = OpenOptions::new().append(true).open(&seg1).expect("append");
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02])
            .expect("write torn tail");
    }

    let (max_lsn, recs) = replay_dir(&dir).expect("torn tail replays cleanly");
    assert_eq!(max_lsn, 2);
    assert_eq!(recs.len(), 2);

    let mut bytes = fs::read(&seg1).expect("read seg1");
    bytes[WAL_HEADER_LEN] ^= 0xFF;
    fs::write(&seg1, &bytes).expect("corrupt rec1");

    let err = replay_dir(&dir).expect_err("mid-stream corruption must fail");
    assert!(matches!(err, MetatronError::CorruptData(_)));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rotate_and_truncate() {
    let dir = temp_wal_dir("rotate_truncate");
    let mut w = WalWriter::open(&dir, 1, IoPath::Posix, 4096, 1024 * 1024).expect("open");
    w.append_and_commit(NsId(1), WalOp::HashOp, b"a")
        .expect("1");
    w.append_and_commit(NsId(1), WalOp::ZSetOp, b"b")
        .expect("2");

    let seq2 = w.rotate().expect("rotate 2");
    assert_eq!(seq2, 2);
    w.append_and_commit(NsId(1), WalOp::QAck, b"c").expect("3");
    w.append_and_commit(NsId(1), WalOp::QNack, b"d").expect("4");

    let seq3 = w.rotate().expect("rotate 3");
    assert_eq!(seq3, 3);
    w.append_and_commit(NsId(1), WalOp::QDlq, b"e").expect("5");

    w.truncate_before(3).expect("truncate before 3");
    assert!(!w.core_dir().join("wal_c01_00000001.log").exists());
    assert!(w.core_dir().join("wal_c01_00000002.log").exists());
    assert!(w.core_dir().join("wal_c01_00000003.log").exists());
    drop(w);

    let (max_lsn, recs) = replay_dir(&dir).expect("replay remaining");
    assert_eq!(max_lsn, 5);
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0].lsn, 3);
    assert_eq!(recs[2].lsn, 5);

    let _ = fs::remove_dir_all(&dir);
}
