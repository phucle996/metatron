use std::fmt;
use std::io;

#[derive(Debug)]
pub enum MetatronError {
    InvalidArgument(String),
    AuthFailed(String),
    PermissionDenied(String),
    NamespaceNotFound(u32),
    NamespaceExists(u32),
    QuotaExceeded(String),
    MemoryPressure(String),
    FencingMismatch {
        expected: u64,
        actual: u64,
    },
    Moved {
        epoch: u64,
        slot: u16,
        target: String,
    },
    NotLeader {
        leader_hint: Option<String>,
    },
    NotFound(String),
    CorruptData(String),
    Protocol(String),
    Io(io::Error),
    Busy(String),
    Internal(String),
}

pub type Result<T> = std::result::Result<T, MetatronError>;

impl fmt::Display for MetatronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(s) => write!(f, "invalid argument: {s}"),
            Self::AuthFailed(s) => write!(f, "authentication failed: {s}"),
            Self::PermissionDenied(s) => write!(f, "permission denied: {s}"),
            Self::NamespaceNotFound(id) => write!(f, "namespace not found: {id}"),
            Self::NamespaceExists(id) => write!(f, "namespace already exists: {id}"),
            Self::QuotaExceeded(s) => write!(f, "quota exceeded: {s}"),
            Self::MemoryPressure(s) => write!(f, "memory pressure: {s}"),
            Self::FencingMismatch { expected, actual } => {
                write!(
                    f,
                    "fencing token mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Moved {
                epoch,
                slot,
                target,
            } => write!(f, "MOVED {epoch} {slot} {target}"),
            Self::NotLeader { leader_hint } => match leader_hint {
                Some(hint) => write!(f, "NOT_LEADER {hint}"),
                None => write!(f, "NOT_LEADER"),
            },
            Self::NotFound(s) => write!(f, "not found: {s}"),
            Self::CorruptData(s) => write!(f, "corrupt data: {s}"),
            Self::Protocol(s) => write!(f, "protocol error: {s}"),
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Busy(s) => write!(f, "busy: {s}"),
            Self::Internal(s) => write!(f, "internal error: {s}"),
        }
    }
}

impl std::error::Error for MetatronError {}

impl From<io::Error> for MetatronError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl MetatronError {
    pub const fn code(&self) -> u16 {
        match self {
            Self::Moved { .. } => 301,
            Self::NotLeader { .. } => 307,
            Self::InvalidArgument(_) | Self::Protocol(_) => 400,
            Self::AuthFailed(_) => 401,
            Self::PermissionDenied(_) => 403,
            Self::NamespaceNotFound(_) | Self::NotFound(_) => 404,
            Self::NamespaceExists(_) | Self::FencingMismatch { .. } => 409,
            Self::QuotaExceeded(_) => 429,
            Self::MemoryPressure(_) | Self::Busy(_) => 503,
            Self::CorruptData(_) | Self::Io(_) | Self::Internal(_) => 500,
        }
    }
}
