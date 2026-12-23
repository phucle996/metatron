use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use metatron_core::{MetatronError, Result, crc32c};
use serde::{Deserialize, Serialize};

use crate::raft::{LogEntry, RaftSnapshot};

const RAFT_MAGIC: [u8; 4] = *b"MTRF";
const RAFT_VERSION: u16 = 1;
const HEADER_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedRaftState {
    pub current_term: u64,
    pub voted_for: Option<u32>,
    pub log: Vec<LogEntry>,
    pub snapshot: Option<RaftSnapshot>,
}

pub fn save_raft_state(path: &Path, state: &PersistedRaftState) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_vec(state)
        .map_err(|e| MetatronError::Internal(format!("serialize raft state: {e}")))?;
    let crc = crc32c(&body);

    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&RAFT_MAGIC);
    out.extend_from_slice(&RAFT_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&body);

    let tmp_path = path.with_extension("bin.tmp");
    let mut file = open_private_write(&tmp_path)?;
    file.write_all(&out)?;
    file.sync_data()?;
    drop(file);
    fs::rename(&tmp_path, path)?;
    Ok(())
}

pub fn load_raft_state(path: &Path) -> Result<Option<PersistedRaftState>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(path)?;
    if raw.len() < HEADER_LEN {
        return Err(MetatronError::CorruptData(
            "raft state file truncated".into(),
        ));
    }
    if raw[0..4] != RAFT_MAGIC {
        return Err(MetatronError::CorruptData(
            "invalid raft state magic".into(),
        ));
    }
    let ver = u16::from_le_bytes([raw[4], raw[5]]);
    if ver != RAFT_VERSION {
        return Err(MetatronError::CorruptData(format!(
            "unsupported raft state version: {ver}"
        )));
    }
    let expected_crc = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let body = &raw[HEADER_LEN..];
    let actual_crc = crc32c(body);
    if actual_crc != expected_crc {
        return Err(MetatronError::CorruptData(format!(
            "raft state crc mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    let state = serde_json::from_slice(body)
        .map_err(|e| MetatronError::CorruptData(format!("decode raft state: {e}")))?;
    Ok(Some(state))
}

fn open_private_write(path: &Path) -> Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        Ok(OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?)
    }
    #[cfg(not(unix))]
    {
        Ok(OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?)
    }
}
