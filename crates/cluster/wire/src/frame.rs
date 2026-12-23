use std::io::{self, Read, Write};

use metatron_core::{
    FLAG_CHUNK_ABORT, FLAG_CHUNK_END, FLAG_CHUNK_MORE, FLAG_CRC32C, FLAG_ZSTD, MTR1_HEADER_LEN,
    MTR1_MAGIC, MTR1_MAX_FRAME_LEN, MTR1_VERSION, MetatronError, MtrOp, Result, crc32c,
};

const CHUNK_FLAGS_MASK: u32 = FLAG_CHUNK_MORE | FLAG_CHUNK_END | FLAG_CHUNK_ABORT;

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
            return Err(MetatronError::Protocol("invalid MTR1 frame magic".into()));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != MTR1_VERSION {
            return Err(MetatronError::Protocol(format!(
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
            return Err(MetatronError::Protocol(format!(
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
            return Err(MetatronError::Protocol(
                "chunk stream already finished".into(),
            ));
        }

        let chunk_flag = header.flags & CHUNK_FLAGS_MASK;
        match chunk_flag {
            0 => {
                if self.active {
                    return Err(MetatronError::Protocol(
                        "missing chunk flag in active chunk stream".into(),
                    ));
                }
                if header.chunk_seq != 0 {
                    return Err(MetatronError::Protocol(format!(
                        "non-zero chunk_seq {} on unchunked frame",
                        header.chunk_seq
                    )));
                }
                self.finished = true;
                Ok(ChunkStatus::Single)
            }
            FLAG_CHUNK_MORE => {
                if header.chunk_seq != self.expected_seq {
                    return Err(MetatronError::Protocol(format!(
                        "chunk_seq mismatch: expected {}, got {}",
                        self.expected_seq, header.chunk_seq
                    )));
                }
                self.expected_seq = self
                    .expected_seq
                    .checked_add(1)
                    .ok_or_else(|| MetatronError::Protocol("chunk_seq overflow".into()))?;
                self.active = true;
                Ok(ChunkStatus::More)
            }
            FLAG_CHUNK_END => {
                if header.chunk_seq != self.expected_seq {
                    return Err(MetatronError::Protocol(format!(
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
                    return Err(MetatronError::Protocol(format!(
                        "chunk_seq mismatch: expected {}, got {}",
                        self.expected_seq, header.chunk_seq
                    )));
                }
                self.active = false;
                self.finished = true;
                Ok(ChunkStatus::Aborted)
            }
            _ => Err(MetatronError::Protocol(
                "mutually exclusive chunk flags set".into(),
            )),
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
    let mut out = Vec::new();
    encode_frame_into(frame, &mut out)?;
    Ok(out)
}

pub fn encode_frame_into(frame: &MtrFrame, out: &mut Vec<u8>) -> Result<()> {
    if frame.payload.len() > MTR1_MAX_FRAME_LEN {
        return Err(MetatronError::Protocol(format!(
            "frame payload {} exceeds max {MTR1_MAX_FRAME_LEN}",
            frame.payload.len()
        )));
    }
    validate_chunk_flags(frame.header.flags)?;

    let compressed;
    let wire_payload: &[u8] = if frame.header.flags & FLAG_ZSTD != 0 {
        compressed = zstd::bulk::compress(&frame.payload, 3)
            .map_err(|e| MetatronError::Protocol(format!("zstd compress failed: {e}")))?;
        if compressed.len() > MTR1_MAX_FRAME_LEN {
            return Err(MetatronError::Protocol(format!(
                "compressed payload {} exceeds max {MTR1_MAX_FRAME_LEN}",
                compressed.len()
            )));
        }
        &compressed
    } else {
        &frame.payload
    };

    let checksum = if frame.header.flags & FLAG_CRC32C != 0 {
        crc32c(wire_payload)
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
        payload_len: wire_payload.len() as u32,
        crc32c: checksum,
        chunk_seq: frame.header.chunk_seq,
    };

    out.reserve(MTR1_HEADER_LEN + wire_payload.len());
    out.extend_from_slice(&wire_header.encode());
    out.extend_from_slice(wire_payload);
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
        .map_err(|_| MetatronError::Protocol("header slice length mismatch".into()))?;
    let mut header = MtrHeader::decode(hdr_bytes)?;
    let total_len = MTR1_HEADER_LEN + header.payload_len as usize;
    if buf.len() < total_len {
        return Ok(None);
    }

    let wire_payload = &buf[MTR1_HEADER_LEN..total_len];
    verify_crc(&header, wire_payload)?;
    let payload = if header.flags & FLAG_ZSTD != 0 {
        let decompressed = decompress_bounded(wire_payload)?;
        header.payload_len = decompressed.len() as u32;
        decompressed
    } else {
        wire_payload.to_vec()
    };

    Ok(Some((MtrFrame { header, payload }, total_len)))
}

pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<MtrFrame>> {
    let mut hdr_buf = [0u8; MTR1_HEADER_LEN];
    let mut filled = 0usize;
    while filled < MTR1_HEADER_LEN {
        match reader.read(&mut hdr_buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(MetatronError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated MTR1 frame header",
                )));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }

    let mut header = MtrHeader::decode(&hdr_buf)?;
    let mut wire_payload = vec![0u8; header.payload_len as usize];
    reader.read_exact(&mut wire_payload)?;
    verify_crc(&header, &wire_payload)?;

    let payload = if header.flags & FLAG_ZSTD != 0 {
        let decompressed = decompress_bounded(&wire_payload)?;
        header.payload_len = decompressed.len() as u32;
        decompressed
    } else {
        wire_payload
    };

    Ok(Some(MtrFrame { header, payload }))
}

fn validate_chunk_flags(flags: u32) -> Result<()> {
    if (flags & CHUNK_FLAGS_MASK).count_ones() > 1 {
        return Err(MetatronError::Protocol(
            "mutually exclusive chunk flags set".into(),
        ));
    }
    Ok(())
}

fn verify_crc(header: &MtrHeader, wire_payload: &[u8]) -> Result<()> {
    if header.flags & FLAG_CRC32C == 0 {
        return Ok(());
    }
    let actual = crc32c(wire_payload);
    if actual != header.crc32c {
        return Err(MetatronError::CorruptData(format!(
            "frame crc32c mismatch: expected 0x{:08x}, got 0x{actual:08x}",
            header.crc32c
        )));
    }
    Ok(())
}

fn decompress_bounded(src: &[u8]) -> Result<Vec<u8>> {
    let decoder = zstd::stream::read::Decoder::new(src)
        .map_err(|e| MetatronError::Protocol(format!("zstd init failed: {e}")))?;
    let mut out = Vec::new();
    let mut limited = decoder.take((MTR1_MAX_FRAME_LEN as u64) + 1);
    limited
        .read_to_end(&mut out)
        .map_err(|e| MetatronError::Protocol(format!("zstd decompress failed: {e}")))?;
    if out.len() > MTR1_MAX_FRAME_LEN {
        return Err(MetatronError::Protocol(format!(
            "decompressed payload exceeds max {MTR1_MAX_FRAME_LEN}"
        )));
    }
    Ok(out)
}
