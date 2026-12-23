use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use metatron_core::{MetatronError, NsId, PermMask, SYSTEM_NS_ID};

use crate::{IdentityStore, SecretSealer, VSEAL_PREFIX, require_perm};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "metatron-identity-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn store_lifecycle_and_zero_fallback() {
    let dir = temp_dir("store");
    let mut store = IdentityStore::open_or_init(&dir, "root-secret").unwrap();

    let id_file = dir.join("ns").join("0000").join("identity.bin");
    let raw = fs::read(&id_file).unwrap();
    assert_eq!(&raw[..4], b"MID1");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&id_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let root_sys = store
        .authenticate(SYSTEM_NS_ID, "root", "root-secret")
        .unwrap();
    assert_eq!(root_sys.ns_id, SYSTEM_NS_ID);
    assert_eq!(root_sys.perms, PermMask::ALL);
    assert!(matches!(
        store.authenticate(NsId(1), "root", "root-secret"),
        Err(MetatronError::AuthFailed(_))
    ));
    assert!(matches!(
        store.authenticate(SYSTEM_NS_ID, "root", "wrong-pass"),
        Err(MetatronError::AuthFailed(_))
    ));

    let app_perms = PermMask::READ
        .union(PermMask::WRITE)
        .union(PermMask::QUEUE)
        .union(PermMask::ANALYZE);
    store
        .upsert_user_grant("alice", Some("alice-pw"), NsId(7), app_perms)
        .unwrap();

    let reloaded = IdentityStore::open_or_init(&dir, "ignored-bootstrap").unwrap();
    let sess = reloaded.authenticate(NsId(7), "alice", "alice-pw").unwrap();
    assert!(require_perm(&sess, PermMask::READ.union(PermMask::QUEUE)).is_ok());
    assert!(require_perm(&sess, PermMask::ANALYZE).is_ok());
    assert!(matches!(
        require_perm(&sess, PermMask::ADMIN),
        Err(MetatronError::PermissionDenied(_))
    ));
    assert!(matches!(
        require_perm(&sess, PermMask::BACKUP),
        Err(MetatronError::PermissionDenied(_))
    ));
    assert!(matches!(
        require_perm(&sess, PermMask::PERF),
        Err(MetatronError::PermissionDenied(_))
    ));
    assert!(matches!(
        reloaded.authenticate(NsId(8), "alice", "alice-pw"),
        Err(MetatronError::AuthFailed(_))
    ));

    let users = reloaded.list_users();
    assert_eq!(users.len(), 2);

    store.revoke_user_grant("alice", NsId(7)).unwrap();
    assert!(matches!(
        store.authenticate(NsId(7), "alice", "alice-pw"),
        Err(MetatronError::AuthFailed(_))
    ));

    let mut tampered = fs::read(&id_file).unwrap();
    tampered[5] ^= 0xFF;
    fs::write(&id_file, tampered).unwrap();
    assert!(matches!(
        IdentityStore::open_or_init(&dir, "root-secret"),
        Err(MetatronError::CorruptData(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn seal_roundtrip_and_tamper() {
    let dir = temp_dir("seal");
    let sealer = SecretSealer::open_or_init(&dir).unwrap();
    let sealed = sealer.seal("s3-super-secret-key").unwrap();
    assert!(sealed.starts_with(VSEAL_PREFIX));
    assert!(SecretSealer::is_sealed(&sealed));

    let reopened = SecretSealer::open_or_init(&dir).unwrap();
    assert_eq!(reopened.unseal(&sealed).unwrap(), "s3-super-secret-key");
    assert_eq!(
        reopened.unseal_if_sealed("plain-token").unwrap(),
        "plain-token"
    );

    let mut bad = sealed.into_bytes();
    let last = bad.len() - 2;
    bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
    let bad = String::from_utf8(bad).unwrap();
    assert!(matches!(
        reopened.unseal(&bad),
        Err(MetatronError::CorruptData(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn replicated_user_sync() {
    let dir1 = temp_dir("repl1");
    let dir2 = temp_dir("repl2");
    let mut leader = IdentityStore::open_or_init(&dir1, "root-pw").unwrap();
    let mut follower = IdentityStore::open_or_init(&dir2, "root-pw").unwrap();

    let (salt, hash) = IdentityStore::hash_password_parts("shared-secret").unwrap();
    leader
        .apply_replicated_grant("carol", Some(salt), Some(hash), NsId(9), PermMask::READ)
        .unwrap();
    follower
        .apply_replicated_grant("carol", Some(salt), Some(hash), NsId(9), PermMask::READ)
        .unwrap();

    assert!(
        follower
            .authenticate(NsId(9), "carol", "shared-secret")
            .is_ok()
    );
    follower.apply_replicated_revoke("carol", NsId(9)).unwrap();
    assert!(
        follower
            .authenticate(NsId(9), "carol", "shared-secret")
            .is_err()
    );

    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
}
