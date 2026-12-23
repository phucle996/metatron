use crate::types::error::{MetatronError, Result};

pub const MTR1_MAGIC: [u8; 4] = *b"MTR1";
pub const MTR1_VERSION: u16 = 1;
pub const MTR1_HEADER_LEN: usize = 32;
pub const MTR1_MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

pub const FLAG_ZSTD: u32 = 1 << 0;
pub const FLAG_ANALYZE: u32 = 1 << 1;
pub const FLAG_PERF: u32 = 1 << 2;
pub const FLAG_CRC32C: u32 = 1 << 3;
pub const FLAG_CHUNK_MORE: u32 = 1 << 4;
pub const FLAG_CHUNK_END: u32 = 1 << 5;
pub const FLAG_CHUNK_ABORT: u32 = 1 << 6;
pub const FLAG_DEDUP_CACHE_HIT: u32 = 1 << 7;
pub const FLAG_CACHE_SKIPPED_PRESSURE: u32 = 1 << 8;
pub const FLAG_READ_REPLICA: u32 = 1 << 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum MtrOp {
    Auth = 0x0001,
    Ping = 0x0002,
    Pong = 0x0003,
    Ok = 0x0004,
    Err = 0x0005,

    NsCreate = 0x0010,
    NsDrop = 0x0011,
    NsList = 0x0012,
    NsStats = 0x0013,
    UserGrant = 0x0018,
    UserRevoke = 0x0019,
    BackupRun = 0x001C,
    RestoreRun = 0x001D,
    SlowLog = 0x001E,

    Get = 0x0020,
    Set = 0x0021,
    MGet = 0x0022,
    MSet = 0x0023,
    Del = 0x0024,
    Cas = 0x0025,
    Incr = 0x0026,
    Ttl = 0x0027,
    Touch = 0x0028,

    RateLimit = 0x0030,
    LeaseAcquire = 0x0031,
    LeaseRenew = 0x0032,
    LeaseRelease = 0x0033,
    HGet = 0x0034,
    HSet = 0x0035,
    HDel = 0x0036,
    ZAdd = 0x0037,
    ZRange = 0x0038,
    ZRem = 0x0039,
    BitSet = 0x003A,
    BitGet = 0x003B,
    BitCount = 0x003C,
    BitPos = 0x003D,
    BitMask = 0x003E,
    BitOp = 0x003F,

    QEnqueue = 0x0040,
    QLeaseJob = 0x0041,
    QAck = 0x0042,
    QNack = 0x0043,
    QDlqPeek = 0x0044,
    QDlqRequeue = 0x0045,
    QStats = 0x0046,

    ClusterStatus = 0x0050,
    ClusterSlots = 0x0051,
    ClusterJoin = 0x0052,
    ClusterLeave = 0x0053,
    ClusterPromote = 0x0054,
    ReplHello = 0x0055,
    ReplSnapshotChunk = 0x0056,
    ReplAppendBatch = 0x0057,
    ReplAck = 0x0058,
    ReplFence = 0x0059,
    ReplStatus = 0x005A,
}

impl MtrOp {
    pub fn from_u16(v: u16) -> Result<Self> {
        match v {
            0x0001 => Ok(Self::Auth),
            0x0002 => Ok(Self::Ping),
            0x0003 => Ok(Self::Pong),
            0x0004 => Ok(Self::Ok),
            0x0005 => Ok(Self::Err),
            0x0010 => Ok(Self::NsCreate),
            0x0011 => Ok(Self::NsDrop),
            0x0012 => Ok(Self::NsList),
            0x0013 => Ok(Self::NsStats),
            0x0018 => Ok(Self::UserGrant),
            0x0019 => Ok(Self::UserRevoke),
            0x001C => Ok(Self::BackupRun),
            0x001D => Ok(Self::RestoreRun),
            0x001E => Ok(Self::SlowLog),
            0x0020 => Ok(Self::Get),
            0x0021 => Ok(Self::Set),
            0x0022 => Ok(Self::MGet),
            0x0023 => Ok(Self::MSet),
            0x0024 => Ok(Self::Del),
            0x0025 => Ok(Self::Cas),
            0x0026 => Ok(Self::Incr),
            0x0027 => Ok(Self::Ttl),
            0x0028 => Ok(Self::Touch),
            0x0030 => Ok(Self::RateLimit),
            0x0031 => Ok(Self::LeaseAcquire),
            0x0032 => Ok(Self::LeaseRenew),
            0x0033 => Ok(Self::LeaseRelease),
            0x0034 => Ok(Self::HGet),
            0x0035 => Ok(Self::HSet),
            0x0036 => Ok(Self::HDel),
            0x0037 => Ok(Self::ZAdd),
            0x0038 => Ok(Self::ZRange),
            0x0039 => Ok(Self::ZRem),
            0x003A => Ok(Self::BitSet),
            0x003B => Ok(Self::BitGet),
            0x003C => Ok(Self::BitCount),
            0x003D => Ok(Self::BitPos),
            0x003E => Ok(Self::BitMask),
            0x003F => Ok(Self::BitOp),
            0x0040 => Ok(Self::QEnqueue),
            0x0041 => Ok(Self::QLeaseJob),
            0x0042 => Ok(Self::QAck),
            0x0043 => Ok(Self::QNack),
            0x0044 => Ok(Self::QDlqPeek),
            0x0045 => Ok(Self::QDlqRequeue),
            0x0046 => Ok(Self::QStats),
            0x0050 => Ok(Self::ClusterStatus),
            0x0051 => Ok(Self::ClusterSlots),
            0x0052 => Ok(Self::ClusterJoin),
            0x0053 => Ok(Self::ClusterLeave),
            0x0054 => Ok(Self::ClusterPromote),
            0x0055 => Ok(Self::ReplHello),
            0x0056 => Ok(Self::ReplSnapshotChunk),
            0x0057 => Ok(Self::ReplAppendBatch),
            0x0058 => Ok(Self::ReplAck),
            0x0059 => Ok(Self::ReplFence),
            0x005A => Ok(Self::ReplStatus),
            _ => Err(MetatronError::Protocol(format!(
                "unknown opcode: 0x{v:04x}"
            ))),
        }
    }
}
