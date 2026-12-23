use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::payload::{
    AuthReq, AuthResp, BitCountReq, BitCountResp, BitGetReq, BitMaskReq, BitMaskResp, BitOpReq,
    BitOpResp, BitPosReq, BitPosResp, BitSetReq, BoolResp, CasReq, CasResp, ClusterSlotsResp,
    ErrResp, HDelReq, HGetReq, HSetReq, IncrReq, IncrResp, KeyReq, LeaseAcquireReq,
    LeaseReleaseReq, LeaseRenewReq, LeaseResp, MGetReq, MGetResp, MSetReq, QAckReq, QAckResp,
    QDlqItem, QDlqPeekReq, QDlqPeekResp, QDlqRequeueReq, QEnqueueReq, QEnqueueResp, QLeaseJobReq,
    QLeaseJobResp, QNackReq, QStatsReq, QStatsResp, RateLimitReq, RateLimitResp, SetReq, TouchReq,
    TtlResp, ValueResp, WirePayload, ZAddReq, ZRangeReq, ZRangeResp, ZRemReq,
};
use crate::wire::{
    CHUNK_FLAGS_MASK, ChunkStatus, ChunkStreamState, FLAG_ANALYZE, FLAG_CHUNK_ABORT,
    FLAG_CHUNK_END, FLAG_CHUNK_MORE, FLAG_CRC32C, FLAG_PERF, FLAG_READ_REPLICA, MTR1_MAGIC,
    MTR1_MAX_FRAME_LEN, MTR1_VERSION, MtrFrame, MtrHeader, MtrOp, encode_frame_into, read_frame,
};

pub struct MetatronClient {
    stream: TcpStream,
    ns_id: u32,
    perms: u32,
    next_req_id: u32,
    analyze: bool,
    perf: bool,
    crc32c: bool,
    read_replica: bool,
    last_analyze: Option<Vec<u8>>,
    payload_buf: Vec<u8>,
    write_buf: Vec<u8>,
}

impl MetatronClient {
    pub fn connect(addr: &str) -> Result<Self> {
        let stream = TcpStream::connect(addr)?;
        Self::from_stream(stream)
    }

    pub fn connect_timeout(addr: SocketAddr, timeout: Duration) -> Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        Self::from_stream(stream)
    }

    fn from_stream(stream: TcpStream) -> Result<Self> {
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            ns_id: 0,
            perms: 0,
            next_req_id: 1,
            analyze: false,
            perf: false,
            crc32c: true,
            read_replica: false,
            last_analyze: None,
            payload_buf: Vec::with_capacity(4096),
            write_buf: Vec::with_capacity(4096),
        })
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.stream.set_read_timeout(timeout)?;
        Ok(())
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.stream.set_write_timeout(timeout)?;
        Ok(())
    }

    pub fn set_analyze(&mut self, enabled: bool) {
        self.analyze = enabled;
    }

    pub fn set_perf(&mut self, enabled: bool) {
        self.perf = enabled;
    }

    pub fn set_crc32c(&mut self, enabled: bool) {
        self.crc32c = enabled;
    }

    pub fn set_read_replica(&mut self, enabled: bool) {
        self.read_replica = enabled;
    }

    pub fn cluster_slots(&mut self) -> Result<ClusterSlotsResp> {
        let flags = self.default_flags();
        let frame = self.request_chunked(MtrOp::ClusterSlots, flags, &[], MTR1_MAX_FRAME_LEN)?;
        ClusterSlotsResp::decode(&frame.payload)
    }

    pub fn last_analyze(&self) -> Option<&[u8]> {
        self.last_analyze.as_deref()
    }

    pub fn ns_id(&self) -> u32 {
        self.ns_id
    }

    pub fn set_ns_id(&mut self, ns_id: u32) {
        self.ns_id = ns_id;
    }

    pub fn perms(&self) -> u32 {
        self.perms
    }

    pub fn auth(&mut self, ns_id: u32, username: &str, password: &str) -> Result<AuthResp> {
        self.last_analyze = None;
        let req = AuthReq {
            username: username.to_owned(),
            password: password.to_owned(),
        };
        self.payload_buf.clear();
        req.encode_into(&mut self.payload_buf)?;
        let flags = if self.crc32c { FLAG_CRC32C } else { 0 };
        let req_id = self.alloc_req_id();
        let frame = MtrFrame::new(
            MtrOp::Auth,
            flags,
            req_id,
            ns_id,
            std::mem::take(&mut self.payload_buf),
        );
        let send_res = self.write_frame_buf(&frame);
        self.payload_buf = frame.payload;
        send_res?;
        self.stream.flush()?;

        let resp = self.recv_chunked(req_id)?;
        let auth = AuthResp::decode(&resp.payload)?;
        if ns_id != 0 && auth.ns_id != ns_id {
            return Err(Error::Protocol(format!(
                "auth namespace mismatch: requested {ns_id}, got {}",
                auth.ns_id
            )));
        }
        self.ns_id = auth.ns_id;
        self.perms = auth.perms;
        Ok(auth)
    }

    pub fn ping(&mut self) -> Result<()> {
        self.last_analyze = None;
        let flags = self.default_flags();
        let resp = self.request(MtrOp::Ping, flags, &[])?;
        if resp.header.opcode != MtrOp::Pong && resp.header.opcode != MtrOp::Ok {
            return Err(Error::Protocol(format!(
                "unexpected ping response opcode: {:?}",
                resp.header.opcode
            )));
        }
        if (resp.header.flags & (FLAG_ANALYZE | FLAG_PERF)) != 0 && !resp.payload.is_empty() {
            self.last_analyze = Some(resp.payload);
        }
        Ok(())
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let resp = self.call_payload(MtrOp::Get, &KeyReq { key: key.to_vec() })?;
        let decoded = ValueResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes;
        Ok(decoded.value)
    }

    pub fn set(&mut self, key: &[u8], value: &[u8], ttl_ms: u64, pinned: bool) -> Result<bool> {
        let req = SetReq {
            key: key.to_vec(),
            value: value.to_vec(),
            ttl_ms,
            pinned,
        };
        let resp = self.call_payload(MtrOp::Set, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn mget(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        let req = MGetReq {
            keys: keys.iter().map(|k| k.to_vec()).collect(),
        };
        let resp = self.call_payload(MtrOp::MGet, &req)?;
        let decoded = MGetResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes;
        Ok(decoded.values)
    }

    pub fn mset(&mut self, items: &[SetReq]) -> Result<bool> {
        let req = MSetReq {
            items: items.to_vec(),
        };
        let resp = self.call_payload(MtrOp::MSet, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn del(&mut self, key: &[u8]) -> Result<bool> {
        let resp = self.call_payload(MtrOp::Del, &KeyReq { key: key.to_vec() })?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn cas(
        &mut self,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: &[u8],
        ttl_ms: u64,
    ) -> Result<bool> {
        let req = CasReq {
            key: key.to_vec(),
            expected: expected.map(|e| e.to_vec()),
            new_value: new_value.to_vec(),
            ttl_ms,
        };
        let resp = self.call_payload(MtrOp::Cas, &req)?;
        let decoded = CasResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes;
        Ok(decoded.swapped)
    }

    pub fn incr(&mut self, key: &[u8], delta: i64, ttl_ms: u64) -> Result<i64> {
        let req = IncrReq {
            key: key.to_vec(),
            delta,
            ttl_ms,
        };
        let resp = self.call_payload(MtrOp::Incr, &req)?;
        let decoded = IncrResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes;
        Ok(decoded.value)
    }

    pub fn ttl(&mut self, key: &[u8]) -> Result<i64> {
        let resp = self.call_payload(MtrOp::Ttl, &KeyReq { key: key.to_vec() })?;
        let decoded = TtlResp::decode(&resp.payload)?;
        Ok(decoded.ttl_ms)
    }

    pub fn touch(&mut self, key: &[u8], ttl_ms: u64) -> Result<bool> {
        let req = TouchReq {
            key: key.to_vec(),
            ttl_ms,
        };
        let resp = self.call_payload(MtrOp::Touch, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn rate_limit(
        &mut self,
        key: &[u8],
        limit: u32,
        window_ms: u64,
        cost: u32,
    ) -> Result<RateLimitResp> {
        let req = RateLimitReq {
            key: key.to_vec(),
            limit,
            window_ms,
            cost,
        };
        let resp = self.call_payload(MtrOp::RateLimit, &req)?;
        let decoded = RateLimitResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes.clone();
        Ok(decoded)
    }

    pub fn lease_acquire(&mut self, key: &[u8], owner: &[u8], ttl_ms: u64) -> Result<LeaseResp> {
        let req = LeaseAcquireReq {
            key: key.to_vec(),
            owner: owner.to_vec(),
            ttl_ms,
        };
        let resp = self.call_payload(MtrOp::LeaseAcquire, &req)?;
        let decoded = LeaseResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes.clone();
        Ok(decoded)
    }

    pub fn lease_renew(
        &mut self,
        key: &[u8],
        owner: &[u8],
        fencing_token: u64,
        ttl_ms: u64,
    ) -> Result<LeaseResp> {
        let req = LeaseRenewReq {
            key: key.to_vec(),
            owner: owner.to_vec(),
            fencing_token,
            ttl_ms,
        };
        let resp = self.call_payload(MtrOp::LeaseRenew, &req)?;
        let decoded = LeaseResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes.clone();
        Ok(decoded)
    }

    pub fn lease_release(&mut self, key: &[u8], owner: &[u8], fencing_token: u64) -> Result<bool> {
        let req = LeaseReleaseReq {
            key: key.to_vec(),
            owner: owner.to_vec(),
            fencing_token,
        };
        let resp = self.call_payload(MtrOp::LeaseRelease, &req)?;
        if resp.payload.is_empty() {
            return Ok(true);
        }
        if let Ok(b) = BoolResp::decode(&resp.payload) {
            self.last_analyze = b.analyze_bytes;
            return Ok(b.ok);
        }
        let l = LeaseResp::decode(&resp.payload)?;
        self.last_analyze = l.analyze_bytes;
        Ok(l.acquired)
    }

    pub fn hget(&mut self, key: &[u8], field: &[u8]) -> Result<Option<Vec<u8>>> {
        let req = HGetReq {
            key: key.to_vec(),
            field: field.to_vec(),
        };
        let resp = self.call_payload(MtrOp::HGet, &req)?;
        let decoded = ValueResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes;
        Ok(decoded.value)
    }

    pub fn hset(&mut self, key: &[u8], field: &[u8], value: &[u8], ttl_ms: u64) -> Result<bool> {
        let req = HSetReq {
            key: key.to_vec(),
            field: field.to_vec(),
            value: value.to_vec(),
            ttl_ms,
        };
        let resp = self.call_payload(MtrOp::HSet, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn hdel(&mut self, key: &[u8], field: &[u8]) -> Result<bool> {
        let req = HDelReq {
            key: key.to_vec(),
            field: field.to_vec(),
        };
        let resp = self.call_payload(MtrOp::HDel, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn zadd(&mut self, key: &[u8], score: f64, member: &[u8], ttl_ms: u64) -> Result<bool> {
        if !score.is_finite() {
            return Err(Error::InvalidArgument("zset score must be finite".into()));
        }
        let req = ZAddReq {
            key: key.to_vec(),
            score,
            member: member.to_vec(),
            ttl_ms,
        };
        let resp = self.call_payload(MtrOp::ZAdd, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn zrange(&mut self, key: &[u8], start: i32, stop: i32) -> Result<Vec<(Vec<u8>, f64)>> {
        let req = ZRangeReq {
            key: key.to_vec(),
            start,
            stop,
        };
        let resp = self.call_payload(MtrOp::ZRange, &req)?;
        let decoded = ZRangeResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes;
        Ok(decoded.items)
    }

    pub fn zrem(&mut self, key: &[u8], member: &[u8]) -> Result<bool> {
        let req = ZRemReq {
            key: key.to_vec(),
            member: member.to_vec(),
        };
        let resp = self.call_payload(MtrOp::ZRem, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn q_enqueue(&mut self, req: &QEnqueueReq) -> Result<QEnqueueResp> {
        let resp = self.call_payload(MtrOp::QEnqueue, req)?;
        let decoded = QEnqueueResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes.clone();
        Ok(decoded)
    }

    pub fn q_lease_job(&mut self, queue: &str, visibility_ms: u64) -> Result<QLeaseJobResp> {
        let req = QLeaseJobReq {
            queue: queue.to_owned(),
            visibility_ms,
        };
        let resp = self.call_payload(MtrOp::QLeaseJob, &req)?;
        let decoded = QLeaseJobResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes.clone();
        Ok(decoded)
    }

    pub fn q_ack(&mut self, req: &QAckReq) -> Result<QAckResp> {
        let resp = self.call_payload(MtrOp::QAck, req)?;
        let decoded = QAckResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes.clone();
        Ok(decoded)
    }

    pub fn q_nack(
        &mut self,
        queue: &str,
        job_id: u64,
        fencing_token: u64,
        requeue_delay_ms: u64,
    ) -> Result<bool> {
        let req = QNackReq {
            queue: queue.to_owned(),
            job_id,
            fencing_token,
            requeue_delay_ms,
        };
        let resp = self.call_payload(MtrOp::QNack, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn q_dlq_peek(&mut self, queue: &str, limit: u32) -> Result<Vec<QDlqItem>> {
        let req = QDlqPeekReq {
            queue: queue.to_owned(),
            limit,
        };
        let resp = self.call_payload(MtrOp::QDlqPeek, &req)?;
        let decoded = QDlqPeekResp::decode(&resp.payload)?;
        Ok(decoded.items)
    }

    pub fn q_dlq_requeue(&mut self, queue: &str, job_id: u64) -> Result<bool> {
        let req = QDlqRequeueReq {
            queue: queue.to_owned(),
            job_id,
        };
        let resp = self.call_payload(MtrOp::QDlqRequeue, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn q_stats(&mut self, queue: &str) -> Result<QStatsResp> {
        let req = QStatsReq {
            queue: queue.to_owned(),
        };
        let resp = self.call_payload(MtrOp::QStats, &req)?;
        QStatsResp::decode(&resp.payload)
    }

    pub fn bit_set(
        &mut self,
        key: &[u8],
        bit_offset: u64,
        value: bool,
        ttl_ms: u64,
        pinned: bool,
    ) -> Result<bool> {
        let req = BitSetReq {
            key: key.to_vec(),
            bit_offset,
            value,
            ttl_ms,
            pinned,
        };
        let resp = self.call_payload(MtrOp::BitSet, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn bit_get(&mut self, key: &[u8], bit_offset: u64) -> Result<bool> {
        let req = BitGetReq {
            key: key.to_vec(),
            bit_offset,
        };
        let resp = self.call_payload(MtrOp::BitGet, &req)?;
        self.decode_bool_or_ok(&resp.payload)
    }

    pub fn bit_count(&mut self, key: &[u8], start_byte: i64, end_byte: i64) -> Result<u64> {
        let req = BitCountReq {
            key: key.to_vec(),
            start_byte,
            end_byte,
        };
        let resp = self.call_payload(MtrOp::BitCount, &req)?;
        let decoded = BitCountResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes;
        Ok(decoded.count)
    }

    pub fn bit_pos(
        &mut self,
        key: &[u8],
        bit: bool,
        start_byte: i64,
        end_byte: i64,
    ) -> Result<Option<u64>> {
        let req = BitPosReq {
            key: key.to_vec(),
            bit,
            start_byte,
            end_byte,
        };
        let resp = self.call_payload(MtrOp::BitPos, &req)?;
        let decoded = BitPosResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes;
        if decoded.pos < 0 {
            Ok(None)
        } else {
            Ok(Some(decoded.pos as u64))
        }
    }

    pub fn bit_mask(&mut self, req: &BitMaskReq) -> Result<BitMaskResp> {
        let resp = self.call_payload(MtrOp::BitMask, req)?;
        let mut decoded = BitMaskResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes.take();
        Ok(decoded)
    }

    pub fn bit_op(&mut self, req: &BitOpReq) -> Result<BitOpResp> {
        let resp = self.call_payload(MtrOp::BitOp, req)?;
        let mut decoded = BitOpResp::decode(&resp.payload)?;
        self.last_analyze = decoded.analyze_bytes.take();
        Ok(decoded)
    }

    pub fn request(&mut self, op: MtrOp, flags: u32, payload: &[u8]) -> Result<MtrFrame> {
        if payload.len() > MTR1_MAX_FRAME_LEN {
            return self.request_chunked(op, flags, payload, MTR1_MAX_FRAME_LEN);
        }
        if flags & CHUNK_FLAGS_MASK != 0 {
            return Err(Error::InvalidArgument(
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
            return Err(Error::InvalidArgument(format!(
                "chunk_size {chunk_size} must be in 1..={MTR1_MAX_FRAME_LEN}"
            )));
        }
        if flags & CHUNK_FLAGS_MASK != 0 {
            return Err(Error::InvalidArgument(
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
            let seq =
                u32::try_from(idx).map_err(|_| Error::Protocol("chunk_seq overflow".into()))?;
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

    pub fn abort_chunked(&mut self, op: MtrOp, req_id: u32, chunk_seq: u32) -> Result<()> {
        let mut flags = FLAG_CHUNK_ABORT;
        if self.crc32c {
            flags |= FLAG_CRC32C;
        }
        let frame = MtrFrame {
            header: MtrHeader {
                magic: MTR1_MAGIC,
                version: MTR1_VERSION,
                opcode: op,
                flags,
                req_id,
                ns_id: self.ns_id,
                payload_len: 0,
                crc32c: 0,
                chunk_seq,
            },
            payload: Vec::new(),
        };
        self.write_frame_buf(&frame)?;
        self.stream.flush()?;
        Ok(())
    }

    pub fn recv_chunked(&mut self, expected_req_id: u32) -> Result<MtrFrame> {
        let mut state = ChunkStreamState::new();
        let mut assembled = Vec::new();
        let mut first_header: Option<MtrHeader> = None;

        loop {
            let frame = read_frame(&mut self.stream)?.ok_or_else(|| {
                Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed while reading MTR1 frame",
                ))
            })?;
            if expected_req_id != 0 && frame.header.req_id != expected_req_id {
                return Err(Error::Protocol(format!(
                    "req_id mismatch: expected {expected_req_id}, got {}",
                    frame.header.req_id
                )));
            }

            match state.advance(&frame.header)? {
                ChunkStatus::Single => return check_response(frame),
                ChunkStatus::More => {
                    if first_header.is_none() {
                        first_header = Some(frame.header);
                    }
                    assembled.extend_from_slice(&frame.payload);
                }
                ChunkStatus::End => {
                    let mut header = first_header.unwrap_or(frame.header);
                    assembled.extend_from_slice(&frame.payload);
                    header.payload_len = u32::try_from(assembled.len())
                        .map_err(|_| Error::Protocol("reassembled payload exceeds u32".into()))?;
                    header.flags &= !CHUNK_FLAGS_MASK;
                    header.chunk_seq = 0;
                    return check_response(MtrFrame {
                        header,
                        payload: assembled,
                    });
                }
                ChunkStatus::Aborted => {
                    return Err(Error::Protocol("peer aborted chunked MTR1 stream".into()));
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

    fn default_flags(&self) -> u32 {
        let mut flags = 0u32;
        if self.crc32c {
            flags |= FLAG_CRC32C;
        }
        if self.analyze {
            flags |= FLAG_ANALYZE;
        }
        if self.perf {
            flags |= FLAG_PERF;
        }
        if self.read_replica {
            flags |= FLAG_READ_REPLICA;
        }
        flags
    }

    fn call_payload<T: WirePayload>(&mut self, op: MtrOp, req: &T) -> Result<MtrFrame> {
        self.last_analyze = None;
        self.payload_buf.clear();
        req.encode_into(&mut self.payload_buf)?;
        let flags = self.default_flags();
        let req_id = self.alloc_req_id();
        let frame = MtrFrame::new(
            op,
            flags,
            req_id,
            self.ns_id,
            std::mem::take(&mut self.payload_buf),
        );
        let send_res = self.write_frame_buf(&frame);
        self.payload_buf = frame.payload;
        send_res?;
        self.stream.flush()?;
        self.recv_chunked(req_id)
    }

    fn decode_bool_or_ok(&mut self, payload: &[u8]) -> Result<bool> {
        if payload.is_empty() {
            return Ok(true);
        }
        let decoded = BoolResp::decode(payload)?;
        self.last_analyze = decoded.analyze_bytes;
        Ok(decoded.ok)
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

fn check_response(frame: MtrFrame) -> Result<MtrFrame> {
    if frame.header.opcode != MtrOp::Err {
        return Ok(frame);
    }
    match ErrResp::decode(&frame.payload) {
        Ok(err) => Err(Error::from_status(err.code, err.message)),
        Err(_) => Err(Error::Protocol(
            String::from_utf8_lossy(&frame.payload).into_owned(),
        )),
    }
}
