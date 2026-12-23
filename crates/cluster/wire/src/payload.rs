use metatron_core::{
    BitOpKind, JobId, JobPriority, MTR1_MAX_FRAME_LEN, MetatronError, NamespaceMode, NamespaceSpec,
    NsId, PermMask, ReplicationMode, Result,
};

pub trait WirePayload: Sized {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()>;

    fn decode(bytes: &[u8]) -> Result<Self>;
}

struct BinWriter<'a> {
    out: &'a mut Vec<u8>,
    start: usize,
}

impl<'a> BinWriter<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        let start = out.len();
        Self { out, start }
    }

    fn write_u8(&mut self, v: u8) {
        self.out.push(v);
    }

    fn write_bool(&mut self, v: bool) {
        self.out.push(u8::from(v));
    }

    fn write_u16(&mut self, v: u16) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    fn write_i32(&mut self, v: i32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    fn write_i64(&mut self, v: i64) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    fn write_f64(&mut self, v: f64) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        let len = u32::try_from(data.len())
            .map_err(|_| MetatronError::Protocol("byte slice length exceeds u32".into()))?;
        self.write_u32(len);
        self.out.extend_from_slice(data);
        Ok(())
    }

    fn write_str(&mut self, s: &str) -> Result<()> {
        self.write_bytes(s.as_bytes())
    }

    fn write_opt_bytes(&mut self, data: Option<&[u8]>) -> Result<()> {
        match data {
            None => {
                self.write_u8(0);
                Ok(())
            }
            Some(b) => {
                self.write_u8(1);
                self.write_bytes(b)
            }
        }
    }

    fn write_opt_str(&mut self, s: Option<&str>) -> Result<()> {
        self.write_opt_bytes(s.map(str::as_bytes))
    }

    fn write_opt_u32(&mut self, v: Option<u32>) {
        match v {
            None => self.write_u8(0),
            Some(x) => {
                self.write_u8(1);
                self.write_u32(x);
            }
        }
    }

    fn write_opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.write_u8(0),
            Some(x) => {
                self.write_u8(1);
                self.write_u64(x);
            }
        }
    }

    fn write_len(&mut self, len: usize) -> Result<()> {
        let n = u32::try_from(len)
            .map_err(|_| MetatronError::Protocol("collection length exceeds u32".into()))?;
        self.write_u32(n);
        Ok(())
    }

    fn finish(self) -> Result<()> {
        let written = self.out.len() - self.start;
        if written > MTR1_MAX_FRAME_LEN {
            self.out.truncate(self.start);
            return Err(MetatronError::Protocol(format!(
                "encoded payload {written} exceeds max {MTR1_MAX_FRAME_LEN}"
            )));
        }
        Ok(())
    }
}

struct BinReader<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(src: &'a [u8]) -> Result<Self> {
        if src.len() > MTR1_MAX_FRAME_LEN {
            return Err(MetatronError::Protocol(format!(
                "payload {} exceeds max {MTR1_MAX_FRAME_LEN}",
                src.len()
            )));
        }
        Ok(Self { src, pos: 0 })
    }

    fn remaining(&self) -> usize {
        self.src.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(MetatronError::Protocol(format!(
                "truncated payload: need {n} bytes, have {}",
                self.remaining()
            )));
        }
        let slice = &self.src[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(MetatronError::Protocol(format!("invalid bool byte: {v}"))),
        }
    }

    fn read_u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f64(&mut self) -> Result<f64> {
        let b = self.take(8)?;
        Ok(f64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn read_str(&mut self) -> Result<String> {
        let len = self.read_u32()? as usize;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|e| MetatronError::Protocol(format!("invalid utf-8 string: {e}")))
    }

    fn read_opt_bytes(&mut self) -> Result<Option<Vec<u8>>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_bytes()?)),
            v => Err(MetatronError::Protocol(format!("invalid option tag: {v}"))),
        }
    }

    fn read_opt_str(&mut self) -> Result<Option<String>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_str()?)),
            v => Err(MetatronError::Protocol(format!("invalid option tag: {v}"))),
        }
    }

    fn read_opt_u32(&mut self) -> Result<Option<u32>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u32()?)),
            v => Err(MetatronError::Protocol(format!("invalid option tag: {v}"))),
        }
    }

    fn read_opt_u64(&mut self) -> Result<Option<u64>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u64()?)),
            v => Err(MetatronError::Protocol(format!("invalid option tag: {v}"))),
        }
    }

    fn read_count(&mut self, min_item_bytes: usize) -> Result<usize> {
        let count = self.read_u32()? as usize;
        let max_possible = self.remaining() / min_item_bytes.max(1);
        if count > max_possible {
            return Err(MetatronError::Protocol(format!(
                "collection count {count} exceeds remaining payload bytes"
            )));
        }
        Ok(count)
    }

    fn finish(self) -> Result<()> {
        if self.remaining() != 0 {
            return Err(MetatronError::Protocol(format!(
                "unexpected {} trailing payload bytes",
                self.remaining()
            )));
        }
        Ok(())
    }
}

fn write_namespace_spec(w: &mut BinWriter<'_>, spec: &NamespaceSpec) -> Result<()> {
    w.write_u32(spec.ns_id.0);
    w.write_str(&spec.name)?;
    w.write_u8(spec.mode as u8);
    w.write_u64(spec.ram_limit_bytes);
    w.write_u64(spec.default_ttl_ms);
    Ok(())
}

fn read_namespace_spec(r: &mut BinReader<'_>) -> Result<NamespaceSpec> {
    let ns_id = NsId(r.read_u32()?);
    let name = r.read_str()?;
    let mode = NamespaceMode::from_u8(r.read_u8()?)?;
    let ram_limit_bytes = r.read_u64()?;
    let default_ttl_ms = r.read_u64()?;
    Ok(NamespaceSpec {
        ns_id,
        name,
        mode,
        ram_limit_bytes,
        default_ttl_ms,
    })
}

fn write_ns_stats(w: &mut BinWriter<'_>, item: &NsStatsResp) -> Result<()> {
    write_namespace_spec(w, &item.spec)?;
    w.write_u64(item.used_bytes);
    w.write_u64(item.key_count);
    w.write_u32(item.queue_count);
    w.write_bool(item.cache_admit);
    w.write_u8(item.sys_ram_pct);
    Ok(())
}

fn read_ns_stats(r: &mut BinReader<'_>) -> Result<NsStatsResp> {
    let spec = read_namespace_spec(r)?;
    let used_bytes = r.read_u64()?;
    let key_count = r.read_u64()?;
    let queue_count = r.read_u32()?;
    let cache_admit = r.read_bool()?;
    let sys_ram_pct = r.read_u8()?;
    Ok(NsStatsResp {
        spec,
        used_bytes,
        key_count,
        queue_count,
        cache_admit,
        sys_ram_pct,
    })
}

fn write_set_req(w: &mut BinWriter<'_>, req: &SetReq) -> Result<()> {
    w.write_bytes(&req.key)?;
    w.write_bytes(&req.value)?;
    w.write_u64(req.ttl_ms);
    w.write_bool(req.pinned);
    Ok(())
}

fn read_set_req(r: &mut BinReader<'_>) -> Result<SetReq> {
    let key = r.read_bytes()?;
    let value = r.read_bytes()?;
    let ttl_ms = r.read_u64()?;
    let pinned = r.read_bool()?;
    Ok(SetReq {
        key,
        value,
        ttl_ms,
        pinned,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthReq {
    pub username: String,
    pub password: String,
}

impl WirePayload for AuthReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.username)?;
        w.write_str(&self.password)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let username = r.read_str()?;
        let password = r.read_str()?;
        r.finish()?;
        Ok(Self { username, password })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthResp {
    pub ns_id: NsId,
    pub perms: PermMask,
}

impl WirePayload for AuthResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u32(self.ns_id.0);
        w.write_u32(self.perms.0);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let ns_id = NsId(r.read_u32()?);
        let perms = PermMask(r.read_u32()?);
        r.finish()?;
        Ok(Self { ns_id, perms })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrResp {
    pub code: u16,
    pub message: String,
}

impl ErrResp {
    pub fn from_error(err: &MetatronError) -> Self {
        Self {
            code: err.code(),
            message: err.to_string(),
        }
    }
}

impl WirePayload for ErrResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u16(self.code);
        w.write_str(&self.message)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let code = r.read_u16()?;
        let message = r.read_str()?;
        r.finish()?;
        Ok(Self { code, message })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsCreateReq {
    pub spec: NamespaceSpec,
    pub replication_mode: ReplicationMode,
    pub replication_factor: u8,
    pub durable_partitions: u16,
}

impl NsCreateReq {
    pub fn standalone(spec: NamespaceSpec) -> Self {
        Self {
            spec,
            replication_mode: ReplicationMode::None,
            replication_factor: 1,
            durable_partitions: 1,
        }
    }
}

impl WirePayload for NsCreateReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        write_namespace_spec(&mut w, &self.spec)?;
        w.write_u8(self.replication_mode as u8);
        w.write_u8(self.replication_factor.max(1));
        w.write_u16(self.durable_partitions.max(1));
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let spec = read_namespace_spec(&mut r)?;
        let (replication_mode, replication_factor, durable_partitions) = if r.remaining() == 0 {
            (ReplicationMode::None, 1, 1)
        } else {
            let mode = ReplicationMode::from_u8(r.read_u8()?)?;
            let rf = r.read_u8()?.max(1);
            let parts = if r.remaining() == 0 {
                1
            } else {
                r.read_u16()?.max(1)
            };
            (mode, rf, parts)
        };
        r.finish()?;
        Ok(Self {
            spec,
            replication_mode,
            replication_factor,
            durable_partitions,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsDropReq {
    pub ns_id: NsId,
}

impl WirePayload for NsDropReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u32(self.ns_id.0);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let ns_id = NsId(r.read_u32()?);
        r.finish()?;
        Ok(Self { ns_id })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsStatsResp {
    pub spec: NamespaceSpec,
    pub used_bytes: u64,
    pub key_count: u64,
    pub queue_count: u32,
    pub cache_admit: bool,
    pub sys_ram_pct: u8,
}

impl WirePayload for NsStatsResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        write_ns_stats(&mut w, self)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let resp = read_ns_stats(&mut r)?;
        r.finish()?;
        Ok(resp)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsListResp {
    pub namespaces: Vec<NsStatsResp>,
}

impl WirePayload for NsListResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_len(self.namespaces.len())?;
        for ns in &self.namespaces {
            write_ns_stats(&mut w, ns)?;
        }
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let count = r.read_count(47)?;
        let mut namespaces = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            namespaces.push(read_ns_stats(&mut r)?);
        }
        r.finish()?;
        Ok(Self { namespaces })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserGrantReq {
    pub username: String,
    pub password: Option<String>,
    pub ns_id: NsId,
    pub perms: PermMask,
}

impl WirePayload for UserGrantReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.username)?;
        w.write_opt_str(self.password.as_deref())?;
        w.write_u32(self.ns_id.0);
        w.write_u32(self.perms.0);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let username = r.read_str()?;
        let password = r.read_opt_str()?;
        let ns_id = NsId(r.read_u32()?);
        let perms = PermMask(r.read_u32()?);
        r.finish()?;
        Ok(Self {
            username,
            password,
            ns_id,
            perms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRevokeReq {
    pub username: String,
    pub ns_id: NsId,
}

impl WirePayload for UserRevokeReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.username)?;
        w.write_u32(self.ns_id.0);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let username = r.read_str()?;
        let ns_id = NsId(r.read_u32()?);
        r.finish()?;
        Ok(Self { username, ns_id })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRunReq {
    pub name: String,
    pub target: String,
    pub ns_id: Option<NsId>,
}

impl WirePayload for BackupRunReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.name)?;
        w.write_str(&self.target)?;
        w.write_opt_u32(self.ns_id.map(|id| id.0));
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let name = r.read_str()?;
        let target = r.read_str()?;
        let ns_id = r.read_opt_u32()?.map(NsId);
        r.finish()?;
        Ok(Self {
            name,
            target,
            ns_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRunReq {
    pub source: String,
    pub ns_id: Option<NsId>,
}

impl WirePayload for RestoreRunReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.source)?;
        w.write_opt_u32(self.ns_id.map(|id| id.0));
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let source = r.read_str()?;
        let ns_id = r.read_opt_u32()?.map(NsId);
        r.finish()?;
        Ok(Self { source, ns_id })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReq {
    pub key: Vec<u8>,
}

impl WirePayload for KeyReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        r.finish()?;
        Ok(Self { key })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetReq {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub ttl_ms: u64,
    pub pinned: bool,
}

impl WirePayload for SetReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        write_set_req(&mut w, self)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let req = read_set_req(&mut r)?;
        r.finish()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueResp {
    pub value: Option<Vec<u8>>,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for ValueResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_opt_bytes(self.value.as_deref())?;
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let value = r.read_opt_bytes()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            value,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MGetReq {
    pub keys: Vec<Vec<u8>>,
}

impl WirePayload for MGetReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_len(self.keys.len())?;
        for key in &self.keys {
            w.write_bytes(key)?;
        }
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let count = r.read_count(4)?;
        let mut keys = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            keys.push(r.read_bytes()?);
        }
        r.finish()?;
        Ok(Self { keys })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MGetResp {
    pub values: Vec<Option<Vec<u8>>>,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for MGetResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_len(self.values.len())?;
        for val in &self.values {
            w.write_opt_bytes(val.as_deref())?;
        }
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let count = r.read_count(1)?;
        let mut values = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            values.push(r.read_opt_bytes()?);
        }
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            values,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MSetReq {
    pub items: Vec<SetReq>,
}

impl WirePayload for MSetReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_len(self.items.len())?;
        for item in &self.items {
            write_set_req(&mut w, item)?;
        }
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let count = r.read_count(17)?;
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            items.push(read_set_req(&mut r)?);
        }
        r.finish()?;
        Ok(Self { items })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasReq {
    pub key: Vec<u8>,
    pub expected: Option<Vec<u8>>,
    pub new_value: Vec<u8>,
    pub ttl_ms: u64,
}

impl WirePayload for CasReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_opt_bytes(self.expected.as_deref())?;
        w.write_bytes(&self.new_value)?;
        w.write_u64(self.ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let expected = r.read_opt_bytes()?;
        let new_value = r.read_bytes()?;
        let ttl_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            key,
            expected,
            new_value,
            ttl_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasResp {
    pub swapped: bool,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for CasResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bool(self.swapped);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let swapped = r.read_bool()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            swapped,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncrReq {
    pub key: Vec<u8>,
    pub delta: i64,
    pub ttl_ms: u64,
}

impl WirePayload for IncrReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_i64(self.delta);
        w.write_u64(self.ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let delta = r.read_i64()?;
        let ttl_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self { key, delta, ttl_ms })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncrResp {
    pub value: i64,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for IncrResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_i64(self.value);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let value = r.read_i64()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            value,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtlResp {
    pub ttl_ms: i64,
}

impl WirePayload for TtlResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_i64(self.ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let ttl_ms = r.read_i64()?;
        r.finish()?;
        Ok(Self { ttl_ms })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchReq {
    pub key: Vec<u8>,
    pub ttl_ms: u64,
}

impl WirePayload for TouchReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_u64(self.ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let ttl_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self { key, ttl_ms })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoolResp {
    pub ok: bool,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for BoolResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bool(self.ok);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let ok = r.read_bool()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self { ok, analyze_bytes })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitReq {
    pub key: Vec<u8>,
    pub limit: u32,
    pub window_ms: u64,
    pub cost: u32,
}

impl WirePayload for RateLimitReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_u32(self.limit);
        w.write_u64(self.window_ms);
        w.write_u32(self.cost);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let limit = r.read_u32()?;
        let window_ms = r.read_u64()?;
        let cost = r.read_u32()?;
        r.finish()?;
        Ok(Self {
            key,
            limit,
            window_ms,
            cost,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitResp {
    pub allowed: bool,
    pub remaining: u32,
    pub retry_after_ms: u64,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for RateLimitResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bool(self.allowed);
        w.write_u32(self.remaining);
        w.write_u64(self.retry_after_ms);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let allowed = r.read_bool()?;
        let remaining = r.read_u32()?;
        let retry_after_ms = r.read_u64()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            allowed,
            remaining,
            retry_after_ms,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseAcquireReq {
    pub key: Vec<u8>,
    pub owner: Vec<u8>,
    pub ttl_ms: u64,
}

impl WirePayload for LeaseAcquireReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.owner)?;
        w.write_u64(self.ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let owner = r.read_bytes()?;
        let ttl_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self { key, owner, ttl_ms })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRenewReq {
    pub key: Vec<u8>,
    pub owner: Vec<u8>,
    pub fencing_token: u64,
    pub ttl_ms: u64,
}

impl WirePayload for LeaseRenewReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.owner)?;
        w.write_u64(self.fencing_token);
        w.write_u64(self.ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let owner = r.read_bytes()?;
        let fencing_token = r.read_u64()?;
        let ttl_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            key,
            owner,
            fencing_token,
            ttl_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseReleaseReq {
    pub key: Vec<u8>,
    pub owner: Vec<u8>,
    pub fencing_token: u64,
}

impl WirePayload for LeaseReleaseReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.owner)?;
        w.write_u64(self.fencing_token);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let owner = r.read_bytes()?;
        let fencing_token = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            key,
            owner,
            fencing_token,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseResp {
    pub acquired: bool,
    pub fencing_token: u64,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for LeaseResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bool(self.acquired);
        w.write_u64(self.fencing_token);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let acquired = r.read_bool()?;
        let fencing_token = r.read_u64()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            acquired,
            fencing_token,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HGetReq {
    pub key: Vec<u8>,
    pub field: Vec<u8>,
}

impl WirePayload for HGetReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.field)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let field = r.read_bytes()?;
        r.finish()?;
        Ok(Self { key, field })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HSetReq {
    pub key: Vec<u8>,
    pub field: Vec<u8>,
    pub value: Vec<u8>,
    pub ttl_ms: u64,
}

impl WirePayload for HSetReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.field)?;
        w.write_bytes(&self.value)?;
        w.write_u64(self.ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let field = r.read_bytes()?;
        let value = r.read_bytes()?;
        let ttl_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            key,
            field,
            value,
            ttl_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HDelReq {
    pub key: Vec<u8>,
    pub field: Vec<u8>,
}

impl WirePayload for HDelReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.field)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let field = r.read_bytes()?;
        r.finish()?;
        Ok(Self { key, field })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ZAddReq {
    pub key: Vec<u8>,
    pub score: f64,
    pub member: Vec<u8>,
    pub ttl_ms: u64,
}

impl WirePayload for ZAddReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_f64(self.score);
        w.write_bytes(&self.member)?;
        w.write_u64(self.ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let score = r.read_f64()?;
        let member = r.read_bytes()?;
        let ttl_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            key,
            score,
            member,
            ttl_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZRangeReq {
    pub key: Vec<u8>,
    pub start: i32,
    pub stop: i32,
}

impl WirePayload for ZRangeReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_i32(self.start);
        w.write_i32(self.stop);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let start = r.read_i32()?;
        let stop = r.read_i32()?;
        r.finish()?;
        Ok(Self { key, start, stop })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZRemReq {
    pub key: Vec<u8>,
    pub member: Vec<u8>,
}

impl WirePayload for ZRemReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.member)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let member = r.read_bytes()?;
        r.finish()?;
        Ok(Self { key, member })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ZRangeResp {
    pub items: Vec<(Vec<u8>, f64)>,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for ZRangeResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_len(self.items.len())?;
        for (member, score) in &self.items {
            w.write_bytes(member)?;
            w.write_f64(*score);
        }
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let count = r.read_count(12)?;
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let member = r.read_bytes()?;
            let score = r.read_f64()?;
            items.push((member, score));
        }
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            items,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QEnqueueReq {
    pub queue: String,
    pub dedup_key: Option<Vec<u8>>,
    pub priority: JobPriority,
    pub delay_ms: u64,
    pub max_retries: u16,
    pub payload: Vec<u8>,
}

impl WirePayload for QEnqueueReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.queue)?;
        w.write_opt_bytes(self.dedup_key.as_deref())?;
        w.write_u8(self.priority as u8);
        w.write_u64(self.delay_ms);
        w.write_u16(self.max_retries);
        w.write_bytes(&self.payload)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let queue = r.read_str()?;
        let dedup_key = r.read_opt_bytes()?;
        let priority = JobPriority::from_u8(r.read_u8()?)?;
        let delay_ms = r.read_u64()?;
        let max_retries = r.read_u16()?;
        let payload = r.read_bytes()?;
        r.finish()?;
        Ok(Self {
            queue,
            dedup_key,
            priority,
            delay_ms,
            max_retries,
            payload,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QEnqueueResp {
    pub job_id: JobId,
    pub dedup_cache_hit: bool,
    pub cached_result: Option<Vec<u8>>,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for QEnqueueResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u64(self.job_id.0);
        w.write_bool(self.dedup_cache_hit);
        w.write_opt_bytes(self.cached_result.as_deref())?;
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let job_id = JobId(r.read_u64()?);
        let dedup_cache_hit = r.read_bool()?;
        let cached_result = r.read_opt_bytes()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            job_id,
            dedup_cache_hit,
            cached_result,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QLeaseJobReq {
    pub queue: String,
    pub visibility_ms: u64,
}

impl WirePayload for QLeaseJobReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.queue)?;
        w.write_u64(self.visibility_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let queue = r.read_str()?;
        let visibility_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            queue,
            visibility_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QLeaseJobResp {
    pub job_id: Option<JobId>,
    pub fencing_token: u64,
    pub attempts: u16,
    pub dedup_key: Option<Vec<u8>>,
    pub payload: Vec<u8>,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for QLeaseJobResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_opt_u64(self.job_id.map(|id| id.0));
        w.write_u64(self.fencing_token);
        w.write_u16(self.attempts);
        w.write_opt_bytes(self.dedup_key.as_deref())?;
        w.write_bytes(&self.payload)?;
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let job_id = r.read_opt_u64()?.map(JobId);
        let fencing_token = r.read_u64()?;
        let attempts = r.read_u16()?;
        let dedup_key = r.read_opt_bytes()?;
        let payload = r.read_bytes()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            job_id,
            fencing_token,
            attempts,
            dedup_key,
            payload,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QAckReq {
    pub queue: String,
    pub job_id: JobId,
    pub fencing_token: u64,
    pub result: Option<Vec<u8>>,
    pub result_ttl_ms: u64,
}

impl WirePayload for QAckReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.queue)?;
        w.write_u64(self.job_id.0);
        w.write_u64(self.fencing_token);
        w.write_opt_bytes(self.result.as_deref())?;
        w.write_u64(self.result_ttl_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let queue = r.read_str()?;
        let job_id = JobId(r.read_u64()?);
        let fencing_token = r.read_u64()?;
        let result = r.read_opt_bytes()?;
        let result_ttl_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            queue,
            job_id,
            fencing_token,
            result,
            result_ttl_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QAckResp {
    pub ok: bool,
    pub cache_skipped_pressure: bool,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for QAckResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bool(self.ok);
        w.write_bool(self.cache_skipped_pressure);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let ok = r.read_bool()?;
        let cache_skipped_pressure = r.read_bool()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            ok,
            cache_skipped_pressure,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QNackReq {
    pub queue: String,
    pub job_id: JobId,
    pub fencing_token: u64,
    pub requeue_delay_ms: u64,
}

impl WirePayload for QNackReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.queue)?;
        w.write_u64(self.job_id.0);
        w.write_u64(self.fencing_token);
        w.write_u64(self.requeue_delay_ms);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let queue = r.read_str()?;
        let job_id = JobId(r.read_u64()?);
        let fencing_token = r.read_u64()?;
        let requeue_delay_ms = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            queue,
            job_id,
            fencing_token,
            requeue_delay_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QDlqPeekReq {
    pub queue: String,
    pub limit: u32,
}

impl WirePayload for QDlqPeekReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.queue)?;
        w.write_u32(self.limit);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let queue = r.read_str()?;
        let limit = r.read_u32()?;
        r.finish()?;
        Ok(Self { queue, limit })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QDlqItem {
    pub job_id: JobId,
    pub attempts: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QDlqPeekResp {
    pub items: Vec<QDlqItem>,
}

impl WirePayload for QDlqPeekResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_len(self.items.len())?;
        for item in &self.items {
            w.write_u64(item.job_id.0);
            w.write_u16(item.attempts);
            w.write_bytes(&item.payload)?;
        }
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let count = r.read_count(14)?;
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let job_id = JobId(r.read_u64()?);
            let attempts = r.read_u16()?;
            let payload = r.read_bytes()?;
            items.push(QDlqItem {
                job_id,
                attempts,
                payload,
            });
        }
        r.finish()?;
        Ok(Self { items })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QDlqRequeueReq {
    pub queue: String,
    pub job_id: JobId,
}

impl WirePayload for QDlqRequeueReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.queue)?;
        w.write_u64(self.job_id.0);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let queue = r.read_str()?;
        let job_id = JobId(r.read_u64()?);
        r.finish()?;
        Ok(Self { queue, job_id })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QStatsReq {
    pub queue: String,
}

impl WirePayload for QStatsReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_str(&self.queue)?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let queue = r.read_str()?;
        r.finish()?;
        Ok(Self { queue })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QStatsResp {
    pub ready_high: u64,
    pub ready_normal: u64,
    pub ready_low: u64,
    pub delayed: u64,
    pub inflight: u64,
    pub dlq: u64,
    pub queue_ram_used: u64,
    pub queue_ram_limit: u64,
}

impl WirePayload for QStatsResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u64(self.ready_high);
        w.write_u64(self.ready_normal);
        w.write_u64(self.ready_low);
        w.write_u64(self.delayed);
        w.write_u64(self.inflight);
        w.write_u64(self.dlq);
        w.write_u64(self.queue_ram_used);
        w.write_u64(self.queue_ram_limit);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let ready_high = r.read_u64()?;
        let ready_normal = r.read_u64()?;
        let ready_low = r.read_u64()?;
        let delayed = r.read_u64()?;
        let inflight = r.read_u64()?;
        let dlq = r.read_u64()?;
        let queue_ram_used = r.read_u64()?;
        let queue_ram_limit = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            ready_high,
            ready_normal,
            ready_low,
            delayed,
            inflight,
            dlq,
            queue_ram_used,
            queue_ram_limit,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitSetReq {
    pub key: Vec<u8>,
    pub bit_offset: u64,
    pub value: bool,
    pub ttl_ms: u64,
    pub pinned: bool,
}

impl WirePayload for BitSetReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_u64(self.bit_offset);
        w.write_bool(self.value);
        w.write_u64(self.ttl_ms);
        w.write_bool(self.pinned);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let bit_offset = r.read_u64()?;
        let value = r.read_bool()?;
        let ttl_ms = r.read_u64()?;
        let pinned = r.read_bool()?;
        r.finish()?;
        Ok(Self {
            key,
            bit_offset,
            value,
            ttl_ms,
            pinned,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitGetReq {
    pub key: Vec<u8>,
    pub bit_offset: u64,
}

impl WirePayload for BitGetReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_u64(self.bit_offset);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let bit_offset = r.read_u64()?;
        r.finish()?;
        Ok(Self { key, bit_offset })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitCountReq {
    pub key: Vec<u8>,
    pub start_byte: i64,
    pub end_byte: i64,
}

impl WirePayload for BitCountReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_i64(self.start_byte);
        w.write_i64(self.end_byte);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let start_byte = r.read_i64()?;
        let end_byte = r.read_i64()?;
        r.finish()?;
        Ok(Self {
            key,
            start_byte,
            end_byte,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitCountResp {
    pub count: u64,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for BitCountResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u64(self.count);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let count = r.read_u64()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            count,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitPosReq {
    pub key: Vec<u8>,
    pub bit: bool,
    pub start_byte: i64,
    pub end_byte: i64,
}

impl WirePayload for BitPosReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_bool(self.bit);
        w.write_i64(self.start_byte);
        w.write_i64(self.end_byte);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let bit = r.read_bool()?;
        let start_byte = r.read_i64()?;
        let end_byte = r.read_i64()?;
        r.finish()?;
        Ok(Self {
            key,
            bit,
            start_byte,
            end_byte,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitPosResp {
    pub pos: i64,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for BitPosResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_i64(self.pos);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let pos = r.read_i64()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self { pos, analyze_bytes })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitMaskReq {
    pub key: Vec<u8>,
    pub byte_offset: u32,
    pub op: BitOpKind,
    pub mask: Vec<u8>,
    pub ttl_ms: u64,
    pub pinned: bool,
}

impl WirePayload for BitMaskReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.key)?;
        w.write_u32(self.byte_offset);
        w.write_u8(self.op as u8);
        w.write_bytes(&self.mask)?;
        w.write_u64(self.ttl_ms);
        w.write_bool(self.pinned);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let key = r.read_bytes()?;
        let byte_offset = r.read_u32()?;
        let op = BitOpKind::from_u8(r.read_u8()?)?;
        let mask = r.read_bytes()?;
        let ttl_ms = r.read_u64()?;
        let pinned = r.read_bool()?;
        r.finish()?;
        Ok(Self {
            key,
            byte_offset,
            op,
            mask,
            ttl_ms,
            pinned,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitMaskResp {
    pub previous: Vec<u8>,
    pub current: Vec<u8>,
    pub popcount: u64,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for BitMaskResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bytes(&self.previous)?;
        w.write_bytes(&self.current)?;
        w.write_u64(self.popcount);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let previous = r.read_bytes()?;
        let current = r.read_bytes()?;
        let popcount = r.read_u64()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            previous,
            current,
            popcount,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitOpReq {
    pub op: BitOpKind,
    pub dst_key: Vec<u8>,
    pub src_keys: Vec<Vec<u8>>,
    pub ttl_ms: u64,
    pub pinned: bool,
}

impl WirePayload for BitOpReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u8(self.op as u8);
        w.write_bytes(&self.dst_key)?;
        w.write_len(self.src_keys.len())?;
        for k in &self.src_keys {
            w.write_bytes(k)?;
        }
        w.write_u64(self.ttl_ms);
        w.write_bool(self.pinned);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let op = BitOpKind::from_u8(r.read_u8()?)?;
        let dst_key = r.read_bytes()?;
        let count = r.read_u32()? as usize;
        if count > MTR1_MAX_FRAME_LEN / 4 {
            return Err(MetatronError::Protocol("too many bitop source keys".into()));
        }
        let mut src_keys = Vec::with_capacity(count);
        for _ in 0..count {
            src_keys.push(r.read_bytes()?);
        }
        let ttl_ms = r.read_u64()?;
        let pinned = r.read_bool()?;
        r.finish()?;
        Ok(Self {
            op,
            dst_key,
            src_keys,
            ttl_ms,
            pinned,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitOpResp {
    pub byte_len: u64,
    pub popcount: u64,
    pub analyze_bytes: Option<Vec<u8>>,
}

impl WirePayload for BitOpResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u64(self.byte_len);
        w.write_u64(self.popcount);
        w.write_opt_bytes(self.analyze_bytes.as_deref())?;
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let byte_len = r.read_u64()?;
        let popcount = r.read_u64()?;
        let analyze_bytes = r.read_opt_bytes()?;
        r.finish()?;
        Ok(Self {
            byte_len,
            popcount,
            analyze_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterNodeStatus {
    pub node_id: u32,
    pub client_addr: String,
    pub peer_addr: String,
    pub core_count: u16,
    pub alive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterDurableGroupStatus {
    pub ns_id: NsId,
    pub partition_id: u16,
    pub term_epoch: u64,
    pub primary_node: u32,
    pub replica_nodes: Vec<u32>,
    pub replication_mode: ReplicationMode,
    pub replication_factor: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterStatusResp {
    pub cluster_enabled: bool,
    pub node_id: u32,
    pub raft_role: String,
    pub raft_term: u64,
    pub leader_id: Option<u32>,
    pub topology_epoch: u64,
    pub nodes: Vec<ClusterNodeStatus>,
    pub durable_groups: Vec<ClusterDurableGroupStatus>,
}

impl WirePayload for ClusterStatusResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_bool(self.cluster_enabled);
        w.write_u32(self.node_id);
        w.write_str(&self.raft_role)?;
        w.write_u64(self.raft_term);
        w.write_opt_u32(self.leader_id);
        w.write_u64(self.topology_epoch);
        w.write_len(self.nodes.len())?;
        for n in &self.nodes {
            w.write_u32(n.node_id);
            w.write_str(&n.client_addr)?;
            w.write_str(&n.peer_addr)?;
            w.write_u16(n.core_count);
            w.write_bool(n.alive);
        }
        w.write_len(self.durable_groups.len())?;
        for g in &self.durable_groups {
            w.write_u32(g.ns_id.0);
            w.write_u16(g.partition_id);
            w.write_u64(g.term_epoch);
            w.write_u32(g.primary_node);
            w.write_len(g.replica_nodes.len())?;
            for &rid in &g.replica_nodes {
                w.write_u32(rid);
            }
            w.write_u8(g.replication_mode as u8);
            w.write_u8(g.replication_factor);
        }
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let cluster_enabled = r.read_bool()?;
        let node_id = r.read_u32()?;
        let raft_role = r.read_str()?;
        let raft_term = r.read_u64()?;
        let leader_id = r.read_opt_u32()?;
        let topology_epoch = r.read_u64()?;
        let n_count = r.read_count(15)?;
        let mut nodes = Vec::with_capacity(n_count);
        for _ in 0..n_count {
            let nid = r.read_u32()?;
            let client_addr = r.read_str()?;
            let peer_addr = r.read_str()?;
            let core_count = r.read_u16()?;
            let alive = r.read_bool()?;
            nodes.push(ClusterNodeStatus {
                node_id: nid,
                client_addr,
                peer_addr,
                core_count,
                alive,
            });
        }
        let g_count = r.read_count(24)?;
        let mut durable_groups = Vec::with_capacity(g_count);
        for _ in 0..g_count {
            let ns_id = NsId(r.read_u32()?);
            let partition_id = r.read_u16()?;
            let term_epoch = r.read_u64()?;
            let primary_node = r.read_u32()?;
            let r_count = r.read_count(4)?;
            let mut replica_nodes = Vec::with_capacity(r_count);
            for _ in 0..r_count {
                replica_nodes.push(r.read_u32()?);
            }
            let replication_mode = ReplicationMode::from_u8(r.read_u8()?)?;
            let replication_factor = r.read_u8()?;
            durable_groups.push(ClusterDurableGroupStatus {
                ns_id,
                partition_id,
                term_epoch,
                primary_node,
                replica_nodes,
                replication_mode,
                replication_factor,
            });
        }
        r.finish()?;
        Ok(Self {
            cluster_enabled,
            node_id,
            raft_role,
            raft_term,
            leader_id,
            topology_epoch,
            nodes,
            durable_groups,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterNodeEndpoint {
    pub node_id: u32,
    pub client_addr: String,
    pub alive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurablePartitionRoute {
    pub ns_id: NsId,
    pub partition_id: u16,
    pub total_partitions: u16,
    pub primary_node: u32,
    pub replica_nodes: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterSlotsResp {
    pub topology_epoch: u64,
    pub slot_owners: Vec<u32>,
    pub nodes: Vec<ClusterNodeEndpoint>,
    pub durable_routes: Vec<DurablePartitionRoute>,
}

impl WirePayload for ClusterSlotsResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u64(self.topology_epoch);
        w.write_len(self.slot_owners.len())?;
        for &owner in &self.slot_owners {
            w.write_u32(owner);
        }
        w.write_len(self.nodes.len())?;
        for n in &self.nodes {
            w.write_u32(n.node_id);
            w.write_str(&n.client_addr)?;
            w.write_bool(n.alive);
        }
        w.write_len(self.durable_routes.len())?;
        for r in &self.durable_routes {
            w.write_u32(r.ns_id.0);
            w.write_u16(r.partition_id);
            w.write_u16(r.total_partitions.max(1));
            w.write_u32(r.primary_node);
            w.write_len(r.replica_nodes.len())?;
            for &rid in &r.replica_nodes {
                w.write_u32(rid);
            }
        }
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let topology_epoch = r.read_u64()?;
        let s_count = r.read_count(4)?;
        let mut slot_owners = Vec::with_capacity(s_count);
        for _ in 0..s_count {
            slot_owners.push(r.read_u32()?);
        }
        let n_count = r.read_count(9)?;
        let mut nodes = Vec::with_capacity(n_count);
        for _ in 0..n_count {
            let node_id = r.read_u32()?;
            let client_addr = r.read_str()?;
            let alive = r.read_bool()?;
            nodes.push(ClusterNodeEndpoint {
                node_id,
                client_addr,
                alive,
            });
        }
        let mut durable_routes = Vec::new();
        if r.remaining() > 0 {
            let d_count = r.read_count(16)?;
            durable_routes.reserve(d_count);
            for _ in 0..d_count {
                let ns_id = NsId(r.read_u32()?);
                let partition_id = r.read_u16()?;
                let total_partitions = r.read_u16()?.max(1);
                let primary_node = r.read_u32()?;
                let rc = r.read_count(4)?;
                let mut replica_nodes = Vec::with_capacity(rc);
                for _ in 0..rc {
                    replica_nodes.push(r.read_u32()?);
                }
                durable_routes.push(DurablePartitionRoute {
                    ns_id,
                    partition_id,
                    total_partitions,
                    primary_node,
                    replica_nodes,
                });
            }
        }
        r.finish()?;
        Ok(Self {
            topology_epoch,
            slot_owners,
            nodes,
            durable_routes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterJoinReq {
    pub node_id: u32,
    pub client_addr: String,
    pub peer_addr: String,
    pub core_count: u16,
}

impl WirePayload for ClusterJoinReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u32(self.node_id);
        w.write_str(&self.client_addr)?;
        w.write_str(&self.peer_addr)?;
        w.write_u16(self.core_count);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let node_id = r.read_u32()?;
        let client_addr = r.read_str()?;
        let peer_addr = r.read_str()?;
        let core_count = r.read_u16()?;
        r.finish()?;
        Ok(Self {
            node_id,
            client_addr,
            peer_addr,
            core_count,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterLeaveReq {
    pub node_id: u32,
}

impl WirePayload for ClusterLeaveReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u32(self.node_id);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let node_id = r.read_u32()?;
        r.finish()?;
        Ok(Self { node_id })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterPromoteReq {
    pub ns_id: NsId,
    pub partition_id: u16,
    pub new_primary: u32,
    pub min_epoch: u64,
}

impl WirePayload for ClusterPromoteReq {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u32(self.ns_id.0);
        w.write_u32(self.new_primary);
        w.write_u64(self.min_epoch);
        w.write_u16(self.partition_id);
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let ns_id = NsId(r.read_u32()?);
        let new_primary = r.read_u32()?;
        let min_epoch = r.read_u64()?;
        let partition_id = if r.remaining() == 0 { 0 } else { r.read_u16()? };
        r.finish()?;
        Ok(Self {
            ns_id,
            partition_id,
            new_primary,
            min_epoch,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplGroupStatus {
    pub ns_id: NsId,
    pub partition_id: u16,
    pub term_epoch: u64,
    pub role: String,
    pub primary_node: u32,
    pub local_lsn: u64,
    pub peer_lsns: Vec<(u32, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplStatusResp {
    pub node_id: u32,
    pub groups: Vec<ReplGroupStatus>,
}

impl WirePayload for ReplStatusResp {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = BinWriter::new(out);
        w.write_u32(self.node_id);
        w.write_len(self.groups.len())?;
        for g in &self.groups {
            w.write_u32(g.ns_id.0);
            w.write_u16(g.partition_id);
            w.write_u64(g.term_epoch);
            w.write_str(&g.role)?;
            w.write_u32(g.primary_node);
            w.write_u64(g.local_lsn);
            w.write_len(g.peer_lsns.len())?;
            for &(pid, lsn) in &g.peer_lsns {
                w.write_u32(pid);
                w.write_u64(lsn);
            }
        }
        w.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = BinReader::new(bytes)?;
        let node_id = r.read_u32()?;
        let g_count = r.read_count(30)?;
        let mut groups = Vec::with_capacity(g_count);
        for _ in 0..g_count {
            let ns_id = NsId(r.read_u32()?);
            let partition_id = r.read_u16()?;
            let term_epoch = r.read_u64()?;
            let role = r.read_str()?;
            let primary_node = r.read_u32()?;
            let local_lsn = r.read_u64()?;
            let p_count = r.read_count(12)?;
            let mut peer_lsns = Vec::with_capacity(p_count);
            for _ in 0..p_count {
                let pid = r.read_u32()?;
                let lsn = r.read_u64()?;
                peer_lsns.push((pid, lsn));
            }
            groups.push(ReplGroupStatus {
                ns_id,
                partition_id,
                term_epoch,
                role,
                primary_node,
                local_lsn,
                peer_lsns,
            });
        }
        r.finish()?;
        Ok(Self { node_id, groups })
    }
}
