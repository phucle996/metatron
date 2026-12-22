use serde::{Deserialize, Serialize};

use crate::types::error::{MetatronError, Result};

pub const SYSTEM_NS_ID: NsId = NsId(0);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct NsId(pub u32);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct QueueId(pub u32);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct JobId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(transparent)]
pub struct PermMask(pub u32);

impl PermMask {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const QUEUE: Self = Self(1 << 2);
    pub const ADMIN: Self = Self(1 << 3);
    pub const BACKUP: Self = Self(1 << 4);
    pub const ANALYZE: Self = Self(1 << 5);
    pub const PERF: Self = Self(1 << 6);
    pub const ALL: Self = Self(0x7F);

    #[inline]
    pub const fn contains(self, req: Self) -> bool {
        (self.0 & req.0) == req.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_uppercase().as_str() {
            "READ" => Ok(Self::READ),
            "WRITE" => Ok(Self::WRITE),
            "QUEUE" => Ok(Self::QUEUE),
            "ADMIN" => Ok(Self::ADMIN),
            "BACKUP" => Ok(Self::BACKUP),
            "ANALYZE" => Ok(Self::ANALYZE),
            "PERF" => Ok(Self::PERF),
            "ALL" => Ok(Self::ALL),
            _ => Err(MetatronError::InvalidArgument(format!(
                "unknown permission: {name}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum NamespaceMode {
    #[default]
    Ephemeral = 0,
    Durable = 1,
}

impl NamespaceMode {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Ephemeral),
            1 => Ok(Self::Durable),
            _ => Err(MetatronError::InvalidArgument(format!(
                "unknown namespace mode: {v}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceSpec {
    pub ns_id: NsId,
    pub name: String,
    pub mode: NamespaceMode,
    pub ram_limit_bytes: u64,
    pub default_ttl_ms: u64,
}

impl NamespaceSpec {
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > 128 {
            return Err(MetatronError::InvalidArgument(
                "namespace name must be 1..=128 bytes".into(),
            ));
        }
        if self.ram_limit_bytes == 0 {
            return Err(MetatronError::InvalidArgument(
                "ram_limit_bytes must be > 0".into(),
            ));
        }
        if self.default_ttl_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "default_ttl_ms must be > 0 so cache drains naturally under pressure".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum EntryKind {
    #[default]
    Kv = 0,
    RateLimit = 1,
    Lease = 2,
    Hash = 3,
    ZSet = 4,
    Bitmap = 5,
}

impl EntryKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Kv),
            1 => Ok(Self::RateLimit),
            2 => Ok(Self::Lease),
            3 => Ok(Self::Hash),
            4 => Ok(Self::ZSet),
            5 => Ok(Self::Bitmap),
            _ => Err(MetatronError::InvalidArgument(format!(
                "unknown entry kind: {v}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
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
            _ => Err(MetatronError::InvalidArgument(format!(
                "unknown bitop kind: {v}"
            ))),
        }
    }

    pub fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "and" => Ok(Self::And),
            "or" => Ok(Self::Or),
            "xor" => Ok(Self::Xor),
            "not" => Ok(Self::Not),
            "andnot" | "and_not" | "clear" => Ok(Self::AndNot),
            _ => Err(MetatronError::InvalidArgument(format!(
                "unknown bitop: {name}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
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
            _ => Err(MetatronError::InvalidArgument(format!(
                "unknown job priority: {v}"
            ))),
        }
    }

    #[inline]
    pub const fn as_index(self) -> usize {
        self as usize
    }
}
