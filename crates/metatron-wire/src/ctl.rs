use std::io::{self, Read, Write};

use metatron_core::{MTR1_MAX_FRAME_LEN, MetatronError, Result, crc32c, crc32c_append};

pub const MCTL_MAGIC: [u8; 4] = *b"MCTL";
pub const MCTL_VERSION: u16 = 1;
pub const MCTL_HEADER_LEN: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum CtlOp {
    Status = 0x0001,
    NsList = 0x0002,
    SlowLog = 0x0003,
    Backup = 0x0004,
    Restore = 0x0005,
    Shutdown = 0x0006,
}

impl CtlOp {
    pub fn from_u16(v: u16) -> Result<Self> {
        match v {
            0x0001 => Ok(Self::Status),
            0x0002 => Ok(Self::NsList),
            0x0003 => Ok(Self::SlowLog),
            0x0004 => Ok(Self::Backup),
            0x0005 => Ok(Self::Restore),
            0x0006 => Ok(Self::Shutdown),
            _ => Err(MetatronError::Protocol(format!(
                "unknown ctl opcode: 0x{v:04x}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtlHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub op: CtlOp,
    pub status: u16,
    pub flags: u16,
    pub payload_len: u32,
    pub crc32c: u32,
}

impl CtlHeader {
    pub fn encode(&self) -> [u8; MCTL_HEADER_LEN] {
        let mut buf = [0u8; MCTL_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&(self.op as u16).to_le_bytes());
        buf[8..10].copy_from_slice(&self.status.to_le_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[16..20].copy_from_slice(&self.crc32c.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; MCTL_HEADER_LEN]) -> Result<Self> {
        let magic = [buf[0], buf[1], buf[2], buf[3]];
        if magic != MCTL_MAGIC {
            return Err(MetatronError::Protocol("invalid MCTL frame magic".into()));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != MCTL_VERSION {
            return Err(MetatronError::Protocol(format!(
                "unsupported MCTL version: {version}"
            )));
        }
        let op = CtlOp::from_u16(u16::from_le_bytes([buf[6], buf[7]]))?;
        let status = u16::from_le_bytes([buf[8], buf[9]]);
        let flags = u16::from_le_bytes([buf[10], buf[11]]);
        let payload_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        if (payload_len as usize) > MTR1_MAX_FRAME_LEN {
            return Err(MetatronError::Protocol(format!(
                "ctl payload_len {payload_len} exceeds max {MTR1_MAX_FRAME_LEN}"
            )));
        }
        let crc = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);

        Ok(Self {
            magic,
            version,
            op,
            status,
            flags,
            payload_len,
            crc32c: crc,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtlFrame {
    pub header: CtlHeader,
    pub payload: Vec<u8>,
}

impl CtlFrame {
    pub fn request(op: CtlOp, payload: Vec<u8>) -> Self {
        Self::response(op, 0, payload)
    }

    pub fn response(op: CtlOp, status: u16, payload: Vec<u8>) -> Self {
        Self {
            header: CtlHeader {
                magic: MCTL_MAGIC,
                version: MCTL_VERSION,
                op,
                status,
                flags: 0,
                payload_len: payload.len() as u32,
                crc32c: 0,
            },
            payload,
        }
    }
}

pub fn encode_ctl_frame(frame: &CtlFrame) -> Result<Vec<u8>> {
    if frame.payload.len() > MTR1_MAX_FRAME_LEN {
        return Err(MetatronError::Protocol(format!(
            "ctl payload {} exceeds max {MTR1_MAX_FRAME_LEN}",
            frame.payload.len()
        )));
    }

    let header = CtlHeader {
        magic: MCTL_MAGIC,
        version: MCTL_VERSION,
        op: frame.header.op,
        status: frame.header.status,
        flags: frame.header.flags,
        payload_len: frame.payload.len() as u32,
        crc32c: 0,
    };
    let mut hdr_bytes = header.encode();
    let checksum = crc32c_append(crc32c(&hdr_bytes[..16]), &frame.payload);
    hdr_bytes[16..20].copy_from_slice(&checksum.to_le_bytes());

    let mut out = Vec::with_capacity(MCTL_HEADER_LEN + frame.payload.len());
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

pub fn write_ctl_frame<W: Write>(writer: &mut W, frame: &CtlFrame) -> Result<()> {
    let encoded = encode_ctl_frame(frame)?;
    writer.write_all(&encoded)?;
    Ok(())
}

pub fn read_ctl_frame_bytes(buf: &[u8]) -> Result<Option<(CtlFrame, usize)>> {
    if buf.len() < MCTL_HEADER_LEN {
        return Ok(None);
    }
    let hdr_bytes: &[u8; MCTL_HEADER_LEN] = buf[..MCTL_HEADER_LEN]
        .try_into()
        .map_err(|_| MetatronError::Protocol("ctl header slice length mismatch".into()))?;
    let header = CtlHeader::decode(hdr_bytes)?;
    let total_len = MCTL_HEADER_LEN + header.payload_len as usize;
    if buf.len() < total_len {
        return Ok(None);
    }

    let payload = &buf[MCTL_HEADER_LEN..total_len];
    verify_ctl_crc(hdr_bytes, payload, header.crc32c)?;
    Ok(Some((
        CtlFrame {
            header,
            payload: payload.to_vec(),
        },
        total_len,
    )))
}

pub fn read_ctl_frame<R: Read>(reader: &mut R) -> Result<Option<CtlFrame>> {
    let mut hdr_buf = [0u8; MCTL_HEADER_LEN];
    let mut filled = 0usize;
    while filled < MCTL_HEADER_LEN {
        match reader.read(&mut hdr_buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(MetatronError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated MCTL frame header",
                )));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }

    let header = CtlHeader::decode(&hdr_buf)?;
    let mut payload = vec![0u8; header.payload_len as usize];
    reader.read_exact(&mut payload)?;
    verify_ctl_crc(&hdr_buf, &payload, header.crc32c)?;
    Ok(Some(CtlFrame { header, payload }))
}

fn verify_ctl_crc(hdr_bytes: &[u8; MCTL_HEADER_LEN], payload: &[u8], expected: u32) -> Result<()> {
    let actual = crc32c_append(crc32c(&hdr_bytes[..16]), payload);
    if actual != expected {
        return Err(MetatronError::CorruptData(format!(
            "ctl crc32c mismatch: expected 0x{expected:08x}, got 0x{actual:08x}"
        )));
    }
    Ok(())
}
