use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use metatron_core::{
    MetatronError, NamespaceMode, NamespaceSpec, NsId, Result, SYSTEM_NS_ID, crc32c,
};

const MAGIC: [u8; 4] = *b"MNS1";
const FORMAT_VERSION: u16 = 1;

#[derive(Debug, Clone)]
pub struct NsCatalog {
    path: PathBuf,
    specs: Vec<NamespaceSpec>,
}

impl NsCatalog {
    pub fn open_or_init(
        data_dir: &Path,
        default_ram_limit_bytes: u64,
        default_ttl_ms: u64,
    ) -> Result<Self> {
        let path = catalog_path(data_dir);
        if path.exists() {
            let bytes = fs::read(&path)?;
            let mut specs = decode_catalog(&bytes)?;
            let mut modified = false;
            if !specs.iter().any(|s| s.ns_id == SYSTEM_NS_ID) {
                specs.push(default_system_spec(default_ram_limit_bytes, default_ttl_ms));
                specs.sort_by_key(|s| s.ns_id);
                modified = true;
            }
            let catalog = Self { path, specs };
            if modified {
                catalog.persist()?;
            }
            return Ok(catalog);
        }

        let system = default_system_spec(default_ram_limit_bytes, default_ttl_ms);
        system.validate()?;
        let catalog = Self {
            path,
            specs: vec![system],
        };
        catalog.persist()?;
        Ok(catalog)
    }

    pub fn get(&self, ns_id: NsId) -> Option<&NamespaceSpec> {
        self.specs.iter().find(|s| s.ns_id == ns_id)
    }

    pub fn list(&self) -> Vec<NamespaceSpec> {
        self.specs.clone()
    }

    pub fn insert(&mut self, spec: NamespaceSpec) -> Result<()> {
        spec.validate()?;
        if self.specs.iter().any(|s| s.ns_id == spec.ns_id) {
            return Err(MetatronError::NamespaceExists(spec.ns_id.0));
        }
        let mut next = self.specs.clone();
        next.push(spec);
        next.sort_by_key(|s| s.ns_id);
        let encoded = encode_catalog(&next)?;
        write_atomic_0600(&self.path, &encoded)?;
        self.specs = next;
        Ok(())
    }

    pub fn upsert(&mut self, spec: NamespaceSpec) -> Result<()> {
        spec.validate()?;
        let mut next = self.specs.clone();
        if let Some(existing) = next.iter_mut().find(|s| s.ns_id == spec.ns_id) {
            *existing = spec;
        } else {
            next.push(spec);
            next.sort_by_key(|s| s.ns_id);
        }
        let encoded = encode_catalog(&next)?;
        write_atomic_0600(&self.path, &encoded)?;
        self.specs = next;
        Ok(())
    }

    pub fn remove(&mut self, ns_id: NsId) -> Result<NamespaceSpec> {
        if ns_id == SYSTEM_NS_ID {
            return Err(MetatronError::InvalidArgument(
                "cannot drop system namespace 0".into(),
            ));
        }
        let mut next = self.specs.clone();
        let Some(pos) = next.iter().position(|s| s.ns_id == ns_id) else {
            return Err(MetatronError::NamespaceNotFound(ns_id.0));
        };
        let removed = next.remove(pos);
        let encoded = encode_catalog(&next)?;
        write_atomic_0600(&self.path, &encoded)?;
        self.specs = next;
        Ok(removed)
    }

    fn persist(&self) -> Result<()> {
        let encoded = encode_catalog(&self.specs)?;
        write_atomic_0600(&self.path, &encoded)
    }
}

fn default_system_spec(ram_limit_bytes: u64, default_ttl_ms: u64) -> NamespaceSpec {
    NamespaceSpec {
        ns_id: SYSTEM_NS_ID,
        name: String::from("system"),
        mode: NamespaceMode::Durable,
        ram_limit_bytes: ram_limit_bytes.max(1024 * 1024),
        default_ttl_ms: default_ttl_ms.max(1000),
    }
}

fn catalog_path(data_dir: &Path) -> PathBuf {
    data_dir.join("ns").join("0000").join("ns_catalog.bin")
}

fn encode_catalog(specs: &[NamespaceSpec]) -> Result<Vec<u8>> {
    let count = u32::try_from(specs.len())
        .map_err(|_| MetatronError::InvalidArgument("too many namespaces".into()))?;
    let mut buf = Vec::with_capacity(14 + specs.len() * 48);
    buf.extend_from_slice(&MAGIC);
    buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());

    for spec in specs {
        let name_bytes = spec.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| MetatronError::InvalidArgument("namespace name too long".into()))?;
        buf.extend_from_slice(&spec.ns_id.0.to_le_bytes());
        buf.push(spec.mode as u8);
        buf.extend_from_slice(&spec.ram_limit_bytes.to_le_bytes());
        buf.extend_from_slice(&spec.default_ttl_ms.to_le_bytes());
        buf.extend_from_slice(&name_len.to_le_bytes());
        buf.extend_from_slice(name_bytes);
    }

    let crc = crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

fn decode_catalog(bytes: &[u8]) -> Result<Vec<NamespaceSpec>> {
    if bytes.len() < 14 {
        return Err(MetatronError::CorruptData(
            "ns_catalog.bin truncated".into(),
        ));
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
            "ns_catalog.bin CRC32C mismatch".into(),
        ));
    }

    if bytes[..4] != MAGIC {
        return Err(MetatronError::CorruptData(
            "ns_catalog.bin magic mismatch".into(),
        ));
    }

    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(MetatronError::CorruptData(format!(
            "unsupported ns_catalog.bin version: {version}"
        )));
    }

    let count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let payload = &bytes[..payload_len];
    let mut off = 10usize;
    let max_possible = payload.len().saturating_sub(off) / 23;
    if count > max_possible {
        return Err(MetatronError::CorruptData(
            "ns_catalog.bin entry count exceeds payload size".into(),
        ));
    }

    let mut specs = Vec::with_capacity(count);
    for _ in 0..count {
        let ns_id = NsId(read_u32(payload, &mut off)?);
        let mode = NamespaceMode::from_u8(read_u8(payload, &mut off)?)?;
        let ram_limit_bytes = read_u64(payload, &mut off)?;
        let default_ttl_ms = read_u64(payload, &mut off)?;
        let name_len = read_u16(payload, &mut off)? as usize;
        let name_slice = read_slice(payload, &mut off, name_len)?;
        let name = std::str::from_utf8(name_slice)
            .map_err(|_| MetatronError::CorruptData("invalid UTF-8 namespace name".into()))?
            .to_owned();
        let spec = NamespaceSpec {
            ns_id,
            name,
            mode,
            ram_limit_bytes,
            default_ttl_ms,
        };
        spec.validate()?;
        specs.push(spec);
    }

    if off != payload_len {
        return Err(MetatronError::CorruptData(
            "unexpected trailing bytes in ns_catalog.bin".into(),
        ));
    }

    specs.sort_by_key(|s| s.ns_id);
    Ok(specs)
}

fn read_slice<'a>(buf: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = off
        .checked_add(len)
        .ok_or_else(|| MetatronError::CorruptData("catalog offset overflow".into()))?;
    let slice = buf
        .get(*off..end)
        .ok_or_else(|| MetatronError::CorruptData("catalog record truncated".into()))?;
    *off = end;
    Ok(slice)
}

fn read_u8(buf: &[u8], off: &mut usize) -> Result<u8> {
    Ok(read_slice(buf, off, 1)?[0])
}

fn read_u16(buf: &[u8], off: &mut usize) -> Result<u16> {
    let b = read_slice(buf, off, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(buf: &[u8], off: &mut usize) -> Result<u32> {
    let b = read_slice(buf, off, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(buf: &[u8], off: &mut usize) -> Result<u64> {
    let b = read_slice(buf, off, 8)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn write_atomic_0600(path: &Path, data: &[u8]) -> Result<()> {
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
