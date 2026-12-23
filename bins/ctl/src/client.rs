use std::io::{self, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::Path;

use metatron_core::{
    FLAG_CHUNK_ABORT, FLAG_CHUNK_END, FLAG_CHUNK_MORE, MTR1_MAGIC, MTR1_MAX_FRAME_LEN,
    MTR1_VERSION, MetatronError, MtrOp, Result,
};
use metatron_wire::{
    AuthReq, AuthResp, ChunkStatus, ChunkStreamState, CtlFrame, CtlOp, ErrResp, MtrFrame,
    MtrHeader, WirePayload, encode_frame_into, read_ctl_frame, read_frame, write_ctl_frame,
};

const CHUNK_FLAGS_MASK: u32 = FLAG_CHUNK_MORE | FLAG_CHUNK_END | FLAG_CHUNK_ABORT;

pub struct MtrClient {
    stream: TcpStream,
    pub ns_id: u32,
    next_req_id: u32,
    write_buf: Vec<u8>,
}

impl MtrClient {
    pub fn connect(addr: &str) -> Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            ns_id: 0,
            next_req_id: 1,
            write_buf: Vec::with_capacity(4096),
        })
    }

    pub fn authenticate(&mut self, ns_id: u32, user: &str, pass: &str) -> Result<AuthResp> {
        self.ns_id = ns_id;
        let payload = AuthReq {
            username: user.to_owned(),
            password: pass.to_owned(),
        }
        .encode()?;
        let resp = self.request(MtrOp::Auth, 0, &payload)?;
        let auth = AuthResp::decode(&resp.payload)?;
        self.ns_id = auth.ns_id.0;
        Ok(auth)
    }

    pub fn request(&mut self, op: MtrOp, flags: u32, payload: &[u8]) -> Result<MtrFrame> {
        if payload.len() > MTR1_MAX_FRAME_LEN {
            return self.request_chunked(op, flags, payload, MTR1_MAX_FRAME_LEN);
        }
        if flags & CHUNK_FLAGS_MASK != 0 {
            return Err(MetatronError::InvalidArgument(
                "chunk flags are managed by chunked streaming helpers".into(),
            ));
        }

        let req_id = self.alloc_req_id();
        let frame = MtrFrame::new(op, flags, req_id, self.ns_id, payload.to_vec());
        self.write_frame_buf(&frame)?;
        self.stream.flush()?;
        self.recv_chunked(req_id)
    }

    pub fn send_chunked(
        &mut self,
        op: MtrOp,
        flags: u32,
        payload: &[u8],
        chunk_size: usize,
    ) -> Result<u32> {
        if chunk_size == 0 || chunk_size > MTR1_MAX_FRAME_LEN {
            return Err(MetatronError::InvalidArgument(format!(
                "chunk_size {chunk_size} must be in 1..={MTR1_MAX_FRAME_LEN}"
            )));
        }
        if flags & CHUNK_FLAGS_MASK != 0 {
            return Err(MetatronError::InvalidArgument(
                "chunk flags must not be pre-set on send_chunked".into(),
            ));
        }

        let req_id = self.alloc_req_id();
        if payload.len() <= chunk_size {
            let frame = MtrFrame::new(op, flags, req_id, self.ns_id, payload.to_vec());
            self.write_frame_buf(&frame)?;
            self.stream.flush()?;
            return Ok(req_id);
        }

        let total_chunks = payload.len().div_ceil(chunk_size);
        for (idx, chunk) in payload.chunks(chunk_size).enumerate() {
            let seq = u32::try_from(idx)
                .map_err(|_| MetatronError::Protocol("chunk_seq overflow".into()))?;
            let chunk_flag = if idx + 1 == total_chunks {
                FLAG_CHUNK_END
            } else {
                FLAG_CHUNK_MORE
            };
            let frame = MtrFrame {
                header: MtrHeader {
                    magic: MTR1_MAGIC,
                    version: MTR1_VERSION,
                    opcode: op,
                    flags: flags | chunk_flag,
                    req_id,
                    ns_id: self.ns_id,
                    payload_len: chunk.len() as u32,
                    crc32c: 0,
                    chunk_seq: seq,
                },
                payload: chunk.to_vec(),
            };
            self.write_frame_buf(&frame)?;
        }
        self.stream.flush()?;
        Ok(req_id)
    }

    pub fn recv_chunked(&mut self, expected_req_id: u32) -> Result<MtrFrame> {
        let mut state = ChunkStreamState::new();
        let mut assembled = Vec::new();
        let mut first_header: Option<MtrHeader> = None;

        loop {
            let frame = read_frame(&mut self.stream)?.ok_or_else(|| {
                MetatronError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed while reading MTR1 frame",
                ))
            })?;
            if expected_req_id != 0 && frame.header.req_id != expected_req_id {
                return Err(MetatronError::Protocol(format!(
                    "req_id mismatch: expected {expected_req_id}, got {}",
                    frame.header.req_id
                )));
            }

            match state.advance(&frame.header)? {
                ChunkStatus::Single => return check_mtr_response(frame),
                ChunkStatus::More => {
                    if first_header.is_none() {
                        first_header = Some(frame.header);
                    }
                    assembled.extend_from_slice(&frame.payload);
                }
                ChunkStatus::End => {
                    let mut header = first_header.unwrap_or(frame.header);
                    assembled.extend_from_slice(&frame.payload);
                    header.payload_len = u32::try_from(assembled.len()).map_err(|_| {
                        MetatronError::Protocol("reassembled payload exceeds u32".into())
                    })?;
                    header.flags &= !CHUNK_FLAGS_MASK;
                    header.chunk_seq = 0;
                    return check_mtr_response(MtrFrame {
                        header,
                        payload: assembled,
                    });
                }
                ChunkStatus::Aborted => {
                    return Err(MetatronError::Protocol(
                        "peer aborted chunked MTR1 stream".into(),
                    ));
                }
            }
        }
    }

    pub fn request_chunked(
        &mut self,
        op: MtrOp,
        flags: u32,
        payload: &[u8],
        chunk_size: usize,
    ) -> Result<MtrFrame> {
        let req_id = self.send_chunked(op, flags, payload, chunk_size)?;
        self.recv_chunked(req_id)
    }

    fn alloc_req_id(&mut self) -> u32 {
        let id = self.next_req_id;
        let next = id.wrapping_add(1);
        self.next_req_id = if next == 0 { 1 } else { next };
        id
    }

    fn write_frame_buf(&mut self, frame: &MtrFrame) -> Result<()> {
        self.write_buf.clear();
        encode_frame_into(frame, &mut self.write_buf)?;
        self.stream.write_all(&self.write_buf)?;
        Ok(())
    }
}

pub struct CtlClient {
    stream: UnixStream,
}

impl CtlClient {
    pub fn connect(uds_path: impl AsRef<Path>) -> Result<Self> {
        let stream = UnixStream::connect(uds_path)?;
        Ok(Self { stream })
    }

    pub fn call(&mut self, op: CtlOp, payload: &[u8]) -> Result<CtlFrame> {
        let req = CtlFrame::request(op, payload.to_vec());
        write_ctl_frame(&mut self.stream, &req)?;
        self.stream.flush()?;

        let resp = read_ctl_frame(&mut self.stream)?.ok_or_else(|| {
            MetatronError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed while reading MCTL frame",
            ))
        })?;
        if resp.header.op != op {
            return Err(MetatronError::Protocol(format!(
                "ctl opcode mismatch: expected {:?}, got {:?}",
                op, resp.header.op
            )));
        }
        if resp.header.status != 0 && !(200..300).contains(&resp.header.status) {
            return Err(decode_ctl_error(resp.header.status, &resp.payload));
        }
        Ok(resp)
    }
}

fn check_mtr_response(frame: MtrFrame) -> Result<MtrFrame> {
    if frame.header.opcode != MtrOp::Err {
        return Ok(frame);
    }
    match ErrResp::decode(&frame.payload) {
        Ok(err) => Err(status_to_error(err.code, err.message)),
        Err(_) => Err(MetatronError::Protocol(
            String::from_utf8_lossy(&frame.payload).into_owned(),
        )),
    }
}

fn decode_ctl_error(status: u16, payload: &[u8]) -> MetatronError {
    if let Ok(err) = ErrResp::decode(payload) {
        return status_to_error(err.code, err.message);
    }
    let msg = String::from_utf8_lossy(payload).into_owned();
    status_to_error(status, msg)
}

fn status_to_error(code: u16, message: String) -> MetatronError {
    match code {
        400 => MetatronError::InvalidArgument(message),
        401 => MetatronError::AuthFailed(message),
        403 => MetatronError::PermissionDenied(message),
        404 => MetatronError::NotFound(message),
        429 => MetatronError::QuotaExceeded(message),
        503 => MetatronError::Busy(message),
        _ => MetatronError::Internal(format!("error {code}: {message}")),
    }
}
