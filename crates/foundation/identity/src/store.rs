use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use metatron_core::{MetatronError, NsId, PermMask, Result, SYSTEM_NS_ID, crc32c};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};

use crate::types::{AuthSession, UserGrant, UserRecord};

const MAGIC: [u8; 4] = *b"MID1";
const FORMAT_VERSION: u16 = 1;
const ROOT_USERNAME: &str = "root";
const MAX_USERNAME_LEN: usize = 128;
const PBKDF2_ITERS: NonZeroU32 = NonZeroU32::new(100_000).unwrap();

#[derive(Debug, Clone)]
pub struct IdentityStore {
    path: PathBuf,
    users: Vec<UserRecord>,
}

impl IdentityStore {
    pub fn open_or_init(data_dir: &Path, bootstrap_root_password: &str) -> Result<Self> {
        let path = identity_path(data_dir);
        if path.exists() {
            let bytes = fs::read(&path)?;
            let users = decode_records(&bytes)?;
            return Ok(Self { path, users });
        }

        if bootstrap_root_password.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "bootstrap root password must not be empty".into(),
            ));
        }

        let (salt, pass_hash) = hash_password(bootstrap_root_password)?;
        let root = UserRecord {
            username: ROOT_USERNAME.to_owned(),
            salt,
            pass_hash,
            grants: vec![UserGrant {
                ns_id: SYSTEM_NS_ID,
                perms: PermMask::ALL,
            }],
            enabled: true,
        };

        let store = Self {
            path,
            users: vec![root],
        };
        store.persist()?;
        Ok(store)
    }

    pub fn upsert_user_grant(
        &mut self,
        username: &str,
        password: Option<&str>,
        ns_id: NsId,
        perms: PermMask,
    ) -> Result<()> {
        validate_username(username)?;
        validate_perm_mask(perms)?;

        let mut next_users = self.users.clone();
        if let Some(user) = next_users.iter_mut().find(|u| u.username == username) {
            if let Some(pw) = password {
                if pw.is_empty() {
                    return Err(MetatronError::InvalidArgument(
                        "password must not be empty".into(),
                    ));
                }
                let (salt, pass_hash) = hash_password(pw)?;
                user.salt = salt;
                user.pass_hash = pass_hash;
            }
            if let Some(grant) = user.grants.iter_mut().find(|g| g.ns_id == ns_id) {
                grant.perms = perms;
            } else {
                user.grants.push(UserGrant { ns_id, perms });
                user.grants.sort_by_key(|g| g.ns_id);
            }
            user.enabled = true;
        } else {
            let pw = password.ok_or_else(|| {
                MetatronError::InvalidArgument(
                    "password is required when creating a new user".into(),
                )
            })?;
            if pw.is_empty() {
                return Err(MetatronError::InvalidArgument(
                    "password must not be empty".into(),
                ));
            }
            let (salt, pass_hash) = hash_password(pw)?;
            next_users.push(UserRecord {
                username: username.to_owned(),
                salt,
                pass_hash,
                grants: vec![UserGrant { ns_id, perms }],
                enabled: true,
            });
            next_users.sort_by(|a, b| a.username.cmp(&b.username));
        }

        let encoded = encode_records(&next_users)?;
        write_atomic_0600(&self.path, &encoded)?;
        self.users = next_users;
        Ok(())
    }

    pub fn revoke_user_grant(&mut self, username: &str, ns_id: NsId) -> Result<()> {
        if username == ROOT_USERNAME && ns_id == SYSTEM_NS_ID {
            return Err(MetatronError::InvalidArgument(
                "cannot revoke root grant on system namespace".into(),
            ));
        }

        let mut next_users = self.users.clone();
        let Some(user) = next_users.iter_mut().find(|u| u.username == username) else {
            return Err(MetatronError::NotFound(format!(
                "user not found: {username}"
            )));
        };

        let prev_len = user.grants.len();
        user.grants.retain(|g| g.ns_id != ns_id);
        if user.grants.len() == prev_len {
            return Ok(());
        }

        let encoded = encode_records(&next_users)?;
        write_atomic_0600(&self.path, &encoded)?;
        self.users = next_users;
        Ok(())
    }

    pub fn authenticate(&self, ns_id: NsId, username: &str, password: &str) -> Result<AuthSession> {
        let Some(user) = self.users.iter().find(|u| u.username == username) else {
            return Err(MetatronError::AuthFailed("invalid credentials".into()));
        };
        if !user.enabled {
            return Err(MetatronError::AuthFailed("account disabled".into()));
        }

        pbkdf2::verify(
            PBKDF2_HMAC_SHA256,
            PBKDF2_ITERS,
            &user.salt,
            password.as_bytes(),
            &user.pass_hash,
        )
        .map_err(|_| MetatronError::AuthFailed("invalid credentials".into()))?;

        let Some(grant) = user.grants.iter().find(|g| g.ns_id == ns_id) else {
            return Err(MetatronError::AuthFailed(format!(
                "no grant for namespace {}",
                ns_id.0
            )));
        };

        Ok(AuthSession {
            username: user.username.clone(),
            ns_id,
            perms: grant.perms,
        })
    }

    pub fn require_perm(session: &AuthSession, req: PermMask) -> Result<()> {
        require_perm(session, req)
    }

    pub fn list_users(&self) -> Vec<(String, Vec<UserGrant>)> {
        self.users
            .iter()
            .map(|u| (u.username.clone(), u.grants.clone()))
            .collect()
    }

    pub fn export_user(&self, username: &str) -> Option<&UserRecord> {
        self.users.iter().find(|u| u.username == username)
    }

    pub fn hash_password_parts(password: &str) -> Result<([u8; 16], [u8; 32])> {
        if password.is_empty() {
            return Err(MetatronError::InvalidArgument(
                "password must not be empty".into(),
            ));
        }
        hash_password(password)
    }

    pub fn apply_replicated_grant(
        &mut self,
        username: &str,
        salt: Option<[u8; 16]>,
        pass_hash: Option<[u8; 32]>,
        ns_id: NsId,
        perms: PermMask,
    ) -> Result<()> {
        validate_username(username)?;
        validate_perm_mask(perms)?;

        let mut next_users = self.users.clone();
        if let Some(user) = next_users.iter_mut().find(|u| u.username == username) {
            if let (Some(s), Some(h)) = (salt, pass_hash) {
                user.salt = s;
                user.pass_hash = h;
            }
            if let Some(grant) = user.grants.iter_mut().find(|g| g.ns_id == ns_id) {
                grant.perms = perms;
            } else {
                user.grants.push(UserGrant { ns_id, perms });
                user.grants.sort_by_key(|g| g.ns_id);
            }
            user.enabled = true;
        } else {
            let (Some(s), Some(h)) = (salt, pass_hash) else {
                return Err(MetatronError::InvalidArgument(
                    "replicated new user requires password salt and hash".into(),
                ));
            };
            next_users.push(UserRecord {
                username: username.to_owned(),
                salt: s,
                pass_hash: h,
                grants: vec![UserGrant { ns_id, perms }],
                enabled: true,
            });
            next_users.sort_by(|a, b| a.username.cmp(&b.username));
        }

        let encoded = encode_records(&next_users)?;
        write_atomic_0600(&self.path, &encoded)?;
        self.users = next_users;
        Ok(())
    }

    pub fn apply_replicated_revoke(&mut self, username: &str, ns_id: NsId) -> Result<()> {
        if username == ROOT_USERNAME && ns_id == SYSTEM_NS_ID {
            return Ok(());
        }
        let mut next_users = self.users.clone();
        let Some(user) = next_users.iter_mut().find(|u| u.username == username) else {
            return Ok(());
        };
        let prev_len = user.grants.len();
        user.grants.retain(|g| g.ns_id != ns_id);
        if user.grants.len() == prev_len {
            return Ok(());
        }
        let encoded = encode_records(&next_users)?;
        write_atomic_0600(&self.path, &encoded)?;
        self.users = next_users;
        Ok(())
    }

    fn persist(&self) -> Result<()> {
        let encoded = encode_records(&self.users)?;
        write_atomic_0600(&self.path, &encoded)
    }
}

pub fn require_perm(session: &AuthSession, req: PermMask) -> Result<()> {
    validate_perm_mask(req)?;
    if session.perms.contains(req) {
        return Ok(());
    }
    Err(MetatronError::PermissionDenied(format!(
        "user '{}' lacks permission 0x{:02x} on ns {}",
        session.username, req.0, session.ns_id.0
    )))
}

fn identity_path(data_dir: &Path) -> PathBuf {
    data_dir.join("ns").join("0000").join("identity.bin")
}

fn validate_username(username: &str) -> Result<()> {
    if username.is_empty() || username.len() > MAX_USERNAME_LEN {
        return Err(MetatronError::InvalidArgument(
            "username must be 1..=128 bytes".into(),
        ));
    }
    if username.bytes().any(|b| b.is_ascii_control()) {
        return Err(MetatronError::InvalidArgument(
            "username must not contain control characters".into(),
        ));
    }
    Ok(())
}

fn validate_perm_mask(perms: PermMask) -> Result<()> {
    if (perms.0 & !PermMask::ALL.0) != 0 {
        return Err(MetatronError::InvalidArgument(format!(
            "unknown permission bits: 0x{:08x}",
            perms.0
        )));
    }
    Ok(())
}

fn hash_password(password: &str) -> Result<([u8; 16], [u8; 32])> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| MetatronError::Internal("system CSPRNG failed".into()))?;
    let mut pass_hash = [0u8; 32];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        PBKDF2_ITERS,
        &salt,
        password.as_bytes(),
        &mut pass_hash,
    );
    Ok((salt, pass_hash))
}

fn encode_records(users: &[UserRecord]) -> Result<Vec<u8>> {
    let user_count = u32::try_from(users.len())
        .map_err(|_| MetatronError::InvalidArgument("too many users".into()))?;
    let mut buf = Vec::with_capacity(14 + users.len() * 96);
    buf.extend_from_slice(&MAGIC);
    buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    buf.extend_from_slice(&user_count.to_le_bytes());

    for user in users {
        let name_bytes = user.username.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| MetatronError::InvalidArgument("username too long".into()))?;
        let grant_count = u32::try_from(user.grants.len())
            .map_err(|_| MetatronError::InvalidArgument("too many grants".into()))?;

        buf.extend_from_slice(&name_len.to_le_bytes());
        buf.extend_from_slice(name_bytes);
        buf.push(u8::from(user.enabled));
        buf.extend_from_slice(&user.salt);
        buf.extend_from_slice(&user.pass_hash);
        buf.extend_from_slice(&grant_count.to_le_bytes());
        for grant in &user.grants {
            buf.extend_from_slice(&grant.ns_id.0.to_le_bytes());
            buf.extend_from_slice(&grant.perms.0.to_le_bytes());
        }
    }

    let checksum = crc32c(&buf);
    buf.extend_from_slice(&checksum.to_le_bytes());
    Ok(buf)
}

fn decode_records(bytes: &[u8]) -> Result<Vec<UserRecord>> {
    if bytes.len() < 14 {
        return Err(MetatronError::CorruptData("identity file truncated".into()));
    }

    let payload_len = bytes.len() - 4;
    let stored_crc = u32::from_le_bytes([
        bytes[payload_len],
        bytes[payload_len + 1],
        bytes[payload_len + 2],
        bytes[payload_len + 3],
    ]);
    let actual_crc = crc32c(&bytes[..payload_len]);
    if stored_crc != actual_crc {
        return Err(MetatronError::CorruptData(
            "identity file CRC32C mismatch".into(),
        ));
    }

    if bytes[..4] != MAGIC {
        return Err(MetatronError::CorruptData(
            "identity file magic mismatch".into(),
        ));
    }

    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(MetatronError::CorruptData(format!(
            "unsupported identity format version: {version}"
        )));
    }

    let user_count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let payload = &bytes[..payload_len];
    let mut off = 10usize;
    let mut users = Vec::with_capacity(user_count.min(4096));

    for _ in 0..user_count {
        let name_len = read_u16(payload, &mut off)? as usize;
        let name_slice = read_slice(payload, &mut off, name_len)?;
        let username = std::str::from_utf8(name_slice)
            .map_err(|_| MetatronError::CorruptData("invalid UTF-8 username".into()))?
            .to_owned();
        validate_username(&username)?;

        let enabled_byte = read_slice(payload, &mut off, 1)?[0];
        let enabled = match enabled_byte {
            0 => false,
            1 => true,
            _ => {
                return Err(MetatronError::CorruptData(
                    "invalid enabled flag in identity record".into(),
                ));
            }
        };

        let mut salt = [0u8; 16];
        salt.copy_from_slice(read_slice(payload, &mut off, 16)?);
        let mut pass_hash = [0u8; 32];
        pass_hash.copy_from_slice(read_slice(payload, &mut off, 32)?);

        let grant_count = read_u32(payload, &mut off)? as usize;
        let remaining_grants_bytes = payload.len().saturating_sub(off);
        if grant_count.saturating_mul(8) > remaining_grants_bytes {
            return Err(MetatronError::CorruptData(
                "identity grant table truncated".into(),
            ));
        }

        let mut grants = Vec::with_capacity(grant_count);
        for _ in 0..grant_count {
            let ns_id = NsId(read_u32(payload, &mut off)?);
            let perms = PermMask(read_u32(payload, &mut off)?);
            validate_perm_mask(perms)?;
            grants.push(UserGrant { ns_id, perms });
        }

        users.push(UserRecord {
            username,
            salt,
            pass_hash,
            grants,
            enabled,
        });
    }

    if off != payload_len {
        return Err(MetatronError::CorruptData(
            "unexpected trailing bytes in identity file".into(),
        ));
    }

    Ok(users)
}

fn read_slice<'a>(buf: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = off
        .checked_add(len)
        .ok_or_else(|| MetatronError::CorruptData("identity offset overflow".into()))?;
    let slice = buf
        .get(*off..end)
        .ok_or_else(|| MetatronError::CorruptData("identity record truncated".into()))?;
    *off = end;
    Ok(slice)
}

fn read_u16(buf: &[u8], off: &mut usize) -> Result<u16> {
    let b = read_slice(buf, off, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(buf: &[u8], off: &mut usize) -> Result<u32> {
    let b = read_slice(buf, off, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn write_atomic_0600(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| MetatronError::InvalidArgument("missing parent directory".into()))?;
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| MetatronError::InvalidArgument("invalid target file name".into()))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, path)?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}
