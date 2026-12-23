use std::path::PathBuf;

use metatron_core::{MetatronError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub ca_cert_path: Option<PathBuf>,
    pub require_client_cert: bool,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert_path: PathBuf::new(),
            key_path: PathBuf::new(),
            ca_cert_path: None,
            require_client_cert: false,
        }
    }
}

impl TlsConfig {
    pub fn validate(&self) -> Result<()> {
        if self.cert_path.as_os_str().is_empty() {
            return Err(MetatronError::InvalidArgument(
                "tls.cert_path must not be empty".into(),
            ));
        }
        if self.key_path.as_os_str().is_empty() {
            return Err(MetatronError::InvalidArgument(
                "tls.key_path must not be empty".into(),
            ));
        }
        if self.require_client_cert {
            let ca_valid = self
                .ca_cert_path
                .as_ref()
                .is_some_and(|p| !p.as_os_str().is_empty());
            if !ca_valid {
                return Err(MetatronError::InvalidArgument(
                    "tls.ca_cert_path is required when tls.require_client_cert is true".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryConfig {
    pub high_watermark_pct: u8,
    pub low_watermark_pct: u8,
    pub queue_reserve_pct: u8,
    pub kernel_commit_pct: u8,
    pub probe_interval_ms: u64,
    pub default_ns_ram_mb: u64,
    pub default_ttl_ms: u64,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            high_watermark_pct: 90,
            low_watermark_pct: 85,
            queue_reserve_pct: 10,
            kernel_commit_pct: 5,
            probe_interval_ms: 2_000,
            default_ns_ram_mb: 256,
            default_ttl_ms: 300_000,
        }
    }
}

impl MemoryConfig {
    pub fn validate(&self) -> Result<()> {
        if self.high_watermark_pct > 98 || self.low_watermark_pct >= self.high_watermark_pct {
            return Err(MetatronError::InvalidArgument(format!(
                "memory watermarks must satisfy low ({}) < high ({}) <= 98",
                self.low_watermark_pct, self.high_watermark_pct
            )));
        }
        if !(1..=50).contains(&self.queue_reserve_pct) {
            return Err(MetatronError::InvalidArgument(format!(
                "memory.queue_reserve_pct ({}) must be in 1..=50",
                self.queue_reserve_pct
            )));
        }
        if !(1..=20).contains(&self.kernel_commit_pct) {
            return Err(MetatronError::InvalidArgument(format!(
                "memory.kernel_commit_pct ({}) must be in 1..=20",
                self.kernel_commit_pct
            )));
        }
        if self.probe_interval_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "memory.probe_interval_ms must be > 0".into(),
            ));
        }
        if self.default_ns_ram_mb == 0 {
            return Err(MetatronError::InvalidArgument(
                "memory.default_ns_ram_mb must be > 0".into(),
            ));
        }
        if self.default_ttl_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "memory.default_ttl_ms must be > 0".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LogFormat {
    #[default]
    Json,
    Text,
}

impl LogFormat {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "text" => Ok(Self::Text),
            _ => Err(MetatronError::InvalidArgument(format!(
                "invalid observability.log_format: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => Err(MetatronError::InvalidArgument(format!(
                "invalid observability.log_level: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    pub log_format: LogFormat,
    pub log_level: LogLevel,
    pub metrics_enabled: bool,
    pub metrics_addr: String,
    pub slow_query_ms: u64,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_format: LogFormat::Json,
            log_level: LogLevel::Info,
            metrics_enabled: false,
            metrics_addr: String::from("127.0.0.1:9420"),
            slow_query_ms: 100,
        }
    }
}

impl ObservabilityConfig {
    pub fn validate(&self) -> Result<()> {
        if self.metrics_enabled {
            validate_host_port(&self.metrics_addr, "observability.metrics_addr")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupConfig {
    pub default_target: String,
    pub s3_endpoint: String,
    pub s3_bucket: String,
    pub s3_region: String,
    pub s3_access_key: String,
    pub s3_secret_key: String,
    pub chunk_size_kb: u32,
    pub chunk_timeout_ms: u64,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            default_target: String::from("local"),
            s3_endpoint: String::new(),
            s3_bucket: String::new(),
            s3_region: String::from("us-east-1"),
            s3_access_key: String::new(),
            s3_secret_key: String::new(),
            chunk_size_kb: 4096,
            chunk_timeout_ms: 30_000,
        }
    }
}

impl BackupConfig {
    pub fn validate(&self) -> Result<()> {
        match self.default_target.as_str() {
            "local" => {}
            "s3" => {
                if self.s3_endpoint.is_empty() {
                    return Err(MetatronError::InvalidArgument(
                        "backup.s3_endpoint must not be empty when default_target is 's3'".into(),
                    ));
                }
                if self.s3_bucket.is_empty() {
                    return Err(MetatronError::InvalidArgument(
                        "backup.s3_bucket must not be empty when default_target is 's3'".into(),
                    ));
                }
            }
            other => {
                return Err(MetatronError::InvalidArgument(format!(
                    "invalid backup.default_target: {other}"
                )));
            }
        }
        if self.chunk_size_kb == 0 || self.chunk_size_kb > 65_536 {
            return Err(MetatronError::InvalidArgument(format!(
                "backup.chunk_size_kb ({}) must be in 1..=65536",
                self.chunk_size_kb
            )));
        }
        if self.chunk_timeout_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "backup.chunk_timeout_ms must be > 0".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterPeerConfig {
    pub node_id: u32,
    pub peer_addr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterConfig {
    pub enabled: bool,
    pub peer_addr: String,
    pub advertise_client_addr: String,
    pub peers: Vec<ClusterPeerConfig>,
    pub heartbeat_ms: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub repl_backlog_mb: u64,
    pub semisync_timeout_ms: u64,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            peer_addr: String::from("127.0.0.1:7520"),
            advertise_client_addr: String::new(),
            peers: Vec::new(),
            heartbeat_ms: 50,
            election_timeout_min_ms: 200,
            election_timeout_max_ms: 400,
            repl_backlog_mb: 64,
            semisync_timeout_ms: 2_000,
        }
    }
}

impl ClusterConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        validate_host_port(&self.peer_addr, "cluster.peer_addr")?;
        if !self.advertise_client_addr.is_empty() {
            validate_host_port(&self.advertise_client_addr, "cluster.advertise_client_addr")?;
        }
        for peer in &self.peers {
            if peer.node_id == 0 {
                return Err(MetatronError::InvalidArgument(
                    "cluster peer node_id must be > 0".into(),
                ));
            }
            validate_host_port(&peer.peer_addr, "cluster.peers")?;
        }
        if self.heartbeat_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "cluster.heartbeat_ms must be > 0".into(),
            ));
        }
        if self.election_timeout_min_ms <= self.heartbeat_ms
            || self.election_timeout_max_ms < self.election_timeout_min_ms
        {
            return Err(MetatronError::InvalidArgument(
                "cluster election timeouts must satisfy heartbeat_ms < min <= max".into(),
            ));
        }
        if self.repl_backlog_mb == 0 {
            return Err(MetatronError::InvalidArgument(
                "cluster.repl_backlog_mb must be > 0".into(),
            ));
        }
        if self.semisync_timeout_ms == 0 {
            return Err(MetatronError::InvalidArgument(
                "cluster.semisync_timeout_ms must be > 0".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetatronConfig {
    pub node_id: u16,
    pub data_dir: PathBuf,
    pub listen_addr: String,
    pub uds_path: PathBuf,
    pub root_password: String,
    pub tls: Option<TlsConfig>,
    pub memory: MemoryConfig,
    pub observability: ObservabilityConfig,
    pub backup: BackupConfig,
    pub cluster: ClusterConfig,
}

impl Default for MetatronConfig {
    fn default() -> Self {
        Self {
            node_id: 1,
            data_dir: PathBuf::from("/var/lib/metatron"),
            listen_addr: String::from("127.0.0.1:7420"),
            uds_path: PathBuf::from("/run/metatron/metatron.sock"),
            root_password: String::new(),
            tls: None,
            memory: MemoryConfig::default(),
            observability: ObservabilityConfig::default(),
            backup: BackupConfig::default(),
            cluster: ClusterConfig::default(),
        }
    }
}

impl MetatronConfig {
    pub fn validate(&self) -> Result<()> {
        if self.data_dir.as_os_str().is_empty() {
            return Err(MetatronError::InvalidArgument(
                "data_dir must not be empty".into(),
            ));
        }
        validate_host_port(&self.listen_addr, "listen_addr")?;
        if self.uds_path.as_os_str().is_empty() {
            return Err(MetatronError::InvalidArgument(
                "uds_path must not be empty".into(),
            ));
        }
        if let Some(ref tls) = self.tls {
            tls.validate()?;
        }
        self.memory.validate()?;
        self.observability.validate()?;
        self.backup.validate()?;
        self.cluster.validate()?;
        if self.cluster.enabled && self.node_id == 0 {
            return Err(MetatronError::InvalidArgument(
                "node_id must be > 0 when cluster.enabled = true".into(),
            ));
        }
        Ok(())
    }
}

fn validate_host_port(addr: &str, field: &str) -> Result<()> {
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return Err(MetatronError::InvalidArgument(format!(
            "{field} must be host:port, got '{addr}'"
        )));
    };
    if host.is_empty() || port_str.parse::<u16>().is_err() {
        return Err(MetatronError::InvalidArgument(format!(
            "{field} must be host:port, got '{addr}'"
        )));
    }
    Ok(())
}
