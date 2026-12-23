use std::io::{self, Read, Write};

use crate::crc32c::crc32c;
use crate::error::{Error, Result};

pub const MTR1_MAGIC: [u8; 4] = *b"MTR1";
pub const MTR1_VERSION: u16 = 1;
pub const MTR1_HEADER_LEN: usize = 32;
pub const MTR1_MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
pub const CLUSTER_SLOTS: usize = 1024;

#[inline]
pub const fn fast_hash_u64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    x ^= x >> 33;
    x = x.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    x ^ (x >> 33)
}

#[inline]
pub fn fast_hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0x9E37_79B9_7F4A_7C15 ^ (bytes.len() as u64);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let w = u64::from_le_bytes(*chunk);
        h = (h ^ w).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 27;
    }
    for &b in rem {
        h = (h ^ (b as u64)).wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^= h >> 31;
    }
    fast_hash_u64(h)
}

#[inline]
pub fn route_key_slot(ns_id: u32, key: &[u8]) -> u16 {
    let kh = fast_hash_bytes(key);
    let h = fast_hash_u64(kh ^ ((ns_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
    (h & ((CLUSTER_SLOTS as u64) - 1)) as u16
}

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

pub const CHUNK_FLAGS_MASK: u32 = FLAG_CHUNK_MORE | FLAG_CHUNK_END | FLAG_CHUNK_ABORT;

pub const PERM_NONE: u32 = 0;
pub const PERM_READ: u32 = 1 << 0;
pub const PERM_WRITE: u32 = 1 << 1;
pub const PERM_QUEUE: u32 = 1 << 2;
pub const PERM_ADMIN: u32 = 1 << 3;
pub const PERM_BACKUP: u32 = 1 << 4;
pub const PERM_ANALYZE: u32 = 1 << 5;
pub const PERM_PERF: u32 = 1 << 6;
pub const PERM_ALL: u32 = 0x7F;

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
            _ => Err(Error::Protocol(format!("unknown opcode: 0x{v:04x}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum BitOpKind {
    #[default]
    And = 0,
    Or = 1,
    Xor = 2,
    Not = 3,
    AndNot = 4,
}

impl BitOpKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::And),
            1 => Ok(Self::Or),
            2 => Ok(Self::Xor),
            3 => Ok(Self::Not),
            4 => Ok(Self::AndNot),
            _ => Err(Error::InvalidArgument(format!("unknown bitop kind: {v}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum JobPriority {
    High = 0,
    #[default]
    Normal = 1,
    Low = 2,
}

impl JobPriority {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::High),
            1 => Ok(Self::Normal),
            2 => Ok(Self::Low),
            _ => Err(Error::InvalidArgument(format!("unknown job priority: {v}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtrHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub opcode: MtrOp,
    pub flags: u32,
    pub req_id: u32,
    pub ns_id: u32,
    pub payload_len: u32,
    pub crc32c: u32,
    pub chunk_seq: u32,
}

impl MtrHeader {
    pub fn encode(&self) -> [u8; MTR1_HEADER_LEN] {
        let mut buf = [0u8; MTR1_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&(self.opcode as u16).to_le_bytes());
        buf[8..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12..16].copy_from_slice(&self.req_id.to_le_bytes());
        buf[16..20].copy_from_slice(&self.ns_id.to_le_bytes());
        buf[20..24].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[24..28].copy_from_slice(&self.crc32c.to_le_bytes());
        buf[28..32].copy_from_slice(&self.chunk_seq.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; MTR1_HEADER_LEN]) -> Result<Self> {
        let magic = [buf[0], buf[1], buf[2], buf[3]];
        if magic != MTR1_MAGIC {
            return Err(Error::Protocol("invalid MTR1 frame magic".into()));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != MTR1_VERSION {
            return Err(Error::Protocol(format!(
                "unsupported MTR1 version: {version}"
            )));
        }
        let opcode = MtrOp::from_u16(u16::from_le_bytes([buf[6], buf[7]]))?;
        let flags = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        validate_chunk_flags(flags)?;
        let req_id = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let ns_id = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let payload_len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        if (payload_len as usize) > MTR1_MAX_FRAME_LEN {
            return Err(Error::Protocol(format!(
                "frame payload_len {payload_len} exceeds max {MTR1_MAX_FRAME_LEN}"
            )));
        }
        let crc = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let chunk_seq = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);

        Ok(Self {
            magic,
            version,
            opcode,
            flags,
            req_id,
            ns_id,
            payload_len,
            crc32c: crc,
            chunk_seq,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtrFrame {
    pub header: MtrHeader,
    pub payload: Vec<u8>,
}

impl MtrFrame {
    pub fn new(opcode: MtrOp, flags: u32, req_id: u32, ns_id: u32, payload: Vec<u8>) -> Self {
        Self {
            header: MtrHeader {
                magic: MTR1_MAGIC,
                version: MTR1_VERSION,
                opcode,
                flags,
                req_id,
                ns_id,
                payload_len: payload.len() as u32,
                crc32c: 0,
                chunk_seq: 0,
            },
            payload,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkStatus {
    Single,
    More,
    End,
    Aborted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChunkStreamState {
    expected_seq: u32,
    active: bool,
    finished: bool,
}

impl ChunkStreamState {
    pub const fn new() -> Self {
        Self {
            expected_seq: 0,
            active: false,
            finished: false,
        }
    }

    pub fn advance(&mut self, header: &MtrHeader) -> Result<ChunkStatus> {
        validate_chunk_flags(header.flags)?;
        if self.finished {
            return Err(Error::Protocol("chunk stream already finished".into()));
        }

        let chunk_flag = header.flags & CHUNK_FLAGS_MASK;
        match chunk_flag {
            0 => {
                if self.active {
                    return Err(Error::Protocol(
                        "missing chunk flag in active chunk stream".into(),
                    ));
                }
                if header.chunk_seq != 0 {
                    return Err(Error::Protocol(format!(
                        "non-zero chunk_seq {} on unchunked frame",
                        header.chunk_seq
                    )));
                }
                self.finished = true;
                Ok(ChunkStatus::Single)
            }
            FLAG_CHUNK_MORE => {
                if header.chunk_seq != self.expected_seq {
                    return Err(Error::Protocol(format!(
                        "chunk_seq mismatch: expected {}, got {}",
                        self.expected_seq, header.chunk_seq
                    )));
                }
                self.expected_seq = self
                    .expected_seq
                    .checked_add(1)
                    .ok_or_else(|| Error::Protocol("chunk_seq overflow".into()))?;
                self.active = true;
                Ok(ChunkStatus::More)
            }
            FLAG_CHUNK_END => {
                if header.chunk_seq != self.expected_seq {
                    return Err(Error::Protocol(format!(
                        "chunk_seq mismatch: expected {}, got {}",
                        self.expected_seq, header.chunk_seq
                    )));
                }
                self.active = false;
                self.finished = true;
                Ok(ChunkStatus::End)
            }
            FLAG_CHUNK_ABORT => {
                if header.chunk_seq != self.expected_seq {
                    return Err(Error::Protocol(format!(
                        "chunk_seq mismatch: expected {}, got {}",
                        self.expected_seq, header.chunk_seq
                    )));
                }
                self.active = false;
                self.finished = true;
                Ok(ChunkStatus::Aborted)
            }
            _ => Err(Error::Protocol("mutually exclusive chunk flags set".into())),
        }
    }

    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

pub fn encode_frame(frame: &MtrFrame) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(MTR1_HEADER_LEN + frame.payload.len());
    encode_frame_into(frame, &mut out)?;
    Ok(out)
}

pub fn encode_frame_into(frame: &MtrFrame, out: &mut Vec<u8>) -> Result<()> {
    if frame.payload.len() > MTR1_MAX_FRAME_LEN {
        return Err(Error::Protocol(format!(
            "frame payload {} exceeds max {MTR1_MAX_FRAME_LEN}",
            frame.payload.len()
        )));
    }
    validate_chunk_flags(frame.header.flags)?;
    if frame.header.flags & FLAG_ZSTD != 0 {
        return Err(Error::Protocol(
            "FLAG_ZSTD is not supported in zero-dependency sdk".into(),
        ));
    }

    let checksum = if frame.header.flags & FLAG_CRC32C != 0 {
        crc32c(&frame.payload)
    } else {
        0
    };

    let wire_header = MtrHeader {
        magic: MTR1_MAGIC,
        version: MTR1_VERSION,
        opcode: frame.header.opcode,
        flags: frame.header.flags,
        req_id: frame.header.req_id,
        ns_id: frame.header.ns_id,
        payload_len: frame.payload.len() as u32,
        crc32c: checksum,
        chunk_seq: frame.header.chunk_seq,
    };

    out.reserve(MTR1_HEADER_LEN + frame.payload.len());
    out.extend_from_slice(&wire_header.encode());
    out.extend_from_slice(&frame.payload);
    Ok(())
}

pub fn write_frame<W: Write>(writer: &mut W, frame: &MtrFrame) -> Result<()> {
    let encoded = encode_frame(frame)?;
    writer.write_all(&encoded)?;
    Ok(())
}

pub fn read_frame_bytes(buf: &[u8]) -> Result<Option<(MtrFrame, usize)>> {
    if buf.len() < MTR1_HEADER_LEN {
        return Ok(None);
    }
    let hdr_bytes: &[u8; MTR1_HEADER_LEN] = buf[..MTR1_HEADER_LEN]
        .try_into()
        .map_err(|_| Error::Protocol("header slice length mismatch".into()))?;
    let header = MtrHeader::decode(hdr_bytes)?;
    let total_len = MTR1_HEADER_LEN + header.payload_len as usize;
    if buf.len() < total_len {
        return Ok(None);
    }
    if header.flags & FLAG_ZSTD != 0 {
        return Err(Error::Protocol(
            "FLAG_ZSTD is not supported in zero-dependency sdk".into(),
        ));
    }

    let wire_payload = &buf[MTR1_HEADER_LEN..total_len];
    verify_crc(&header, wire_payload)?;
    Ok(Some((
        MtrFrame {
            header,
            payload: wire_payload.to_vec(),
        },
        total_len,
    )))
}

pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<MtrFrame>> {
    let mut hdr_buf = [0u8; MTR1_HEADER_LEN];
    let mut filled = 0usize;
    while filled < MTR1_HEADER_LEN {
        match reader.read(&mut hdr_buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated MTR1 frame header",
                )));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }

    let header = MtrHeader::decode(&hdr_buf)?;
    if header.flags & FLAG_ZSTD != 0 {
        return Err(Error::Protocol(
            "FLAG_ZSTD is not supported in zero-dependency sdk".into(),
        ));
    }

    let mut payload = vec![0u8; header.payload_len as usize];
    reader.read_exact(&mut payload)?;
    verify_crc(&header, &payload)?;
    Ok(Some(MtrFrame { header, payload }))
}

pub(crate) fn validate_chunk_flags(flags: u32) -> Result<()> {
    if (flags & CHUNK_FLAGS_MASK).count_ones() > 1 {
        return Err(Error::Protocol("mutually exclusive chunk flags set".into()));
    }
    Ok(())
}

fn verify_crc(header: &MtrHeader, wire_payload: &[u8]) -> Result<()> {
    if header.flags & FLAG_CRC32C == 0 {
        return Ok(());
    }
    let actual = crc32c(wire_payload);
    if actual != header.crc32c {
        return Err(Error::CorruptData(format!(
            "frame crc32c mismatch: expected 0x{:08x}, got 0x{actual:08x}",
            header.crc32c
        )));
    }
    Ok(())
}
