use std::fmt;
use std::io;

#[derive(Debug)]
pub enum Error {
    InvalidArgument(String),
    AuthFailed(String),
    PermissionDenied(String),
    NotFound(String),
    Conflict(String),
    QuotaExceeded(String),
    Busy(String),
    CorruptData(String),
    Protocol(String),
    Moved(String),
    NotLeader(String),
    Server { code: u16, message: String },
    Io(io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub const fn code(&self) -> u16 {
        match self {
            Self::Moved(_) => 301,
            Self::NotLeader(_) => 307,
            Self::InvalidArgument(_) | Self::Protocol(_) => 400,
            Self::AuthFailed(_) => 401,
            Self::PermissionDenied(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::QuotaExceeded(_) => 429,
            Self::Busy(_) => 503,
            Self::CorruptData(_) | Self::Io(_) => 500,
            Self::Server { code, .. } => *code,
        }
    }

    pub fn from_status(code: u16, message: String) -> Self {
        match code {
            301 => Self::Moved(message),
            307 => Self::NotLeader(message),
            400 => Self::InvalidArgument(message),
            401 => Self::AuthFailed(message),
            403 => Self::PermissionDenied(message),
            404 => Self::NotFound(message),
            409 => Self::Conflict(message),
            429 => Self::QuotaExceeded(message),
            503 => Self::Busy(message),
            _ => Self::Server { code, message },
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(s) => write!(f, "invalid argument: {s}"),
            Self::AuthFailed(s) => write!(f, "authentication failed: {s}"),
            Self::PermissionDenied(s) => write!(f, "permission denied: {s}"),
            Self::NotFound(s) => write!(f, "not found: {s}"),
            Self::Conflict(s) => write!(f, "conflict: {s}"),
            Self::QuotaExceeded(s) => write!(f, "quota exceeded: {s}"),
            Self::Busy(s) => write!(f, "busy: {s}"),
            Self::CorruptData(s) => write!(f, "corrupt data: {s}"),
            Self::Protocol(s) => write!(f, "protocol error: {s}"),
            Self::Moved(s) => write!(f, "moved: {s}"),
            Self::NotLeader(s) => write!(f, "not leader: {s}"),
            Self::Server { code, message } => write!(f, "server error {code}: {message}"),
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
