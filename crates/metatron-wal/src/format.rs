use metatron_core::{MetatronError, NsId, Result, crc32c, crc32c_append};

pub const WAL_HEADER_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WalOp {
    KvSet = 1,
    KvDel = 2,
    RateLimit = 3,
    Lease = 4,
    HashOp = 5,
    ZSetOp = 6,
    QEnqueue = 7,
    QLease = 8,
    QAck = 9,
    QNack = 10,
    QDlq = 11,
    NsSpec = 12,
    BitmapOp = 13,
}

impl WalOp {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::KvSet),
            2 => Ok(Self::KvDel),
            3 => Ok(Self::RateLimit),
            4 => Ok(Self::Lease),
            5 => Ok(Self::HashOp),
            6 => Ok(Self::ZSetOp),
            7 => Ok(Self::QEnqueue),
            8 => Ok(Self::QLease),
            9 => Ok(Self::QAck),
            10 => Ok(Self::QNack),
            11 => Ok(Self::QDlq),
            12 => Ok(Self::NsSpec),
            13 => Ok(Self::BitmapOp),
            _ => Err(MetatronError::CorruptData(format!("unknown wal op: {v}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub lsn: u64,
    pub ns_id: NsId,
    pub op: WalOp,
    pub payload: Vec<u8>,
}

pub(crate) fn encode_record_into(
    dst: &mut [u8],
    lsn: u64,
    ns_id: NsId,
    op: WalOp,
    flags: u8,
    payload: &[u8],
) -> Result<usize> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| MetatronError::InvalidArgument("wal payload exceeds u32::MAX".into()))?;
    let total = WAL_HEADER_LEN
        .checked_add(payload.len())
        .ok_or_else(|| MetatronError::InvalidArgument("wal record size overflow".into()))?;
    if dst.len() < total {
        return Err(MetatronError::InvalidArgument(
            "wal encode buffer too small".into(),
        ));
    }

    dst[0..4].copy_from_slice(&payload_len.to_le_bytes());
    dst[4..12].copy_from_slice(&lsn.to_le_bytes());
    dst[12..16].copy_from_slice(&ns_id.0.to_le_bytes());
    dst[16] = op as u8;
    dst[17] = flags;
    dst[18..20].copy_from_slice(&0u16.to_le_bytes());

    let crc = crc32c_append(crc32c(&dst[4..20]), payload);
    dst[20..24].copy_from_slice(&crc.to_le_bytes());
    dst[WAL_HEADER_LEN..total].copy_from_slice(payload);
    Ok(total)
}

pub(crate) struct DecodedSegment {
    pub records: Vec<WalRecord>,
    pub valid_len: usize,
    pub max_lsn: u64,
}

pub(crate) fn decode_segment(data: &[u8], allow_torn_tail: bool) -> Result<DecodedSegment> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    let mut max_lsn = 0u64;

    while pos < data.len() {
        let remaining = data.len() - pos;
        if remaining < WAL_HEADER_LEN {
            if allow_torn_tail {
                break;
            }
            return Err(MetatronError::CorruptData(format!(
                "truncated wal header at offset {pos}"
            )));
        }

        let hdr = &data[pos..pos + WAL_HEADER_LEN];
        let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let lsn = u64::from_le_bytes([
            hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11],
        ]);
        let ns_id = NsId(u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]));
        let op_byte = hdr[16];
        let stored_crc = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);

        let Some(payload_end) = pos
            .checked_add(WAL_HEADER_LEN)
            .and_then(|v| v.checked_add(payload_len))
        else {
            if allow_torn_tail {
                break;
            }
            return Err(MetatronError::CorruptData(format!(
                "wal payload length overflow at offset {pos}"
            )));
        };

        if payload_end > data.len() {
            if allow_torn_tail {
                break;
            }
            return Err(MetatronError::CorruptData(format!(
                "truncated wal payload at offset {pos}"
            )));
        }

        if allow_torn_tail && lsn == 0 && op_byte == 0 && data[pos..].iter().all(|&b| b == 0) {
            break;
        }

        let payload = &data[pos + WAL_HEADER_LEN..payload_end];
        let calc_crc = crc32c_append(crc32c(&hdr[4..20]), payload);
        if calc_crc != stored_crc {
            return Err(MetatronError::CorruptData(format!(
                "wal crc32c mismatch at offset {pos}: stored=0x{stored_crc:08x} calc=0x{calc_crc:08x}"
            )));
        }

        let op = WalOp::from_u8(op_byte)?;
        if lsn > max_lsn {
            max_lsn = lsn;
        }
        records.push(WalRecord {
            lsn,
            ns_id,
            op,
            payload: payload.to_vec(),
        });
        pos = payload_end;
    }

    Ok(DecodedSegment {
        records,
        valid_len: pos,
        max_lsn,
    })
}
