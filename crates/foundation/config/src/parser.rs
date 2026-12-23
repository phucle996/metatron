use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use metatron_core::{MetatronError, Result};

use crate::types::{ClusterPeerConfig, LogFormat, LogLevel, MetatronConfig, TlsConfig};

const FORBIDDEN_CORE_KEYS: &[&str] = &["cores", "worker_cores", "num_cores", "worker_threads"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    Tls,
    Memory,
    Observability,
    Backup,
    Cluster,
}

impl Section {
    fn as_prefix(self) -> &'static str {
        match self {
            Self::Root => "",
            Self::Tls => "tls.",
            Self::Memory => "memory.",
            Self::Observability => "observability.",
            Self::Backup => "backup.",
            Self::Cluster => "cluster.",
        }
    }
}

impl MetatronConfig {
    pub fn from_toml_str(input: &str) -> Result<Self> {
        from_toml_str(input)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        from_file(path)
    }
}

pub fn from_file(path: &Path) -> Result<MetatronConfig> {
    let raw = fs::read_to_string(path)?;
    from_toml_str(&raw)
}

pub fn from_toml_str(input: &str) -> Result<MetatronConfig> {
    let mut cfg = MetatronConfig::default();
    let mut section = Section::Root;
    let mut seen_keys = HashSet::<String>::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw_line)?.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix('[') {
            let Some(name) = rest.strip_suffix(']') else {
                return Err(parse_err(line_no, "unterminated section header"));
            };
            section = match name.trim() {
                "tls" => {
                    cfg.tls.get_or_insert_with(TlsConfig::default);
                    Section::Tls
                }
                "memory" => Section::Memory,
                "observability" => Section::Observability,
                "backup" => Section::Backup,
                "cluster" => Section::Cluster,
                other => {
                    return Err(parse_err(
                        line_no,
                        &format!("unknown config section '[{other}]'"),
                    ));
                }
            };
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(parse_err(line_no, "expected 'key = value'"));
        };
        let key_trimmed = raw_key.trim();
        let val_trimmed = raw_val.trim();
        if key_trimmed.is_empty() || val_trimmed.is_empty() {
            return Err(parse_err(line_no, "empty key or value"));
        }

        let full_key = format!("{}{}", section.as_prefix(), key_trimmed);
        let leaf_key = full_key.rsplit('.').next().unwrap_or(&full_key);
        if FORBIDDEN_CORE_KEYS.contains(&leaf_key) {
            return Err(parse_err(
                line_no,
                &format!(
                    "'{full_key}' is forbidden; core count is probed exclusively by metatron_core::boot_probe()"
                ),
            ));
        }

        if !seen_keys.insert(full_key.clone()) {
            return Err(parse_err(
                line_no,
                &format!("duplicate config key '{full_key}'"),
            ));
        }

        match full_key.as_str() {
            "node_id" => cfg.node_id = parse_u16(val_trimmed, line_no)?,
            "data_dir" => cfg.data_dir = PathBuf::from(parse_string(val_trimmed, line_no)?),
            "listen_addr" => cfg.listen_addr = parse_string(val_trimmed, line_no)?,
            "uds_path" => cfg.uds_path = PathBuf::from(parse_string(val_trimmed, line_no)?),
            "root_password" => cfg.root_password = parse_string(val_trimmed, line_no)?,

            "tls.cert_path" => {
                cfg.tls.get_or_insert_with(TlsConfig::default).cert_path =
                    PathBuf::from(parse_string(val_trimmed, line_no)?);
            }
            "tls.key_path" => {
                cfg.tls.get_or_insert_with(TlsConfig::default).key_path =
                    PathBuf::from(parse_string(val_trimmed, line_no)?);
            }
            "tls.ca_cert_path" => {
                let s = parse_string(val_trimmed, line_no)?;
                cfg.tls.get_or_insert_with(TlsConfig::default).ca_cert_path = if s.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(s))
                };
            }
            "tls.require_client_cert" => {
                cfg.tls
                    .get_or_insert_with(TlsConfig::default)
                    .require_client_cert = parse_bool(val_trimmed, line_no)?;
            }

            "memory.high_watermark_pct" => {
                cfg.memory.high_watermark_pct = parse_u8(val_trimmed, line_no)?;
            }
            "memory.low_watermark_pct" => {
                cfg.memory.low_watermark_pct = parse_u8(val_trimmed, line_no)?;
            }
            "memory.queue_reserve_pct" => {
                cfg.memory.queue_reserve_pct = parse_u8(val_trimmed, line_no)?;
            }
            "memory.kernel_commit_pct" => {
                cfg.memory.kernel_commit_pct = parse_u8(val_trimmed, line_no)?;
            }
            "memory.probe_interval_ms" => {
                cfg.memory.probe_interval_ms = parse_u64(val_trimmed, line_no)?;
            }
            "memory.default_ns_ram_mb" => {
                cfg.memory.default_ns_ram_mb = parse_u64(val_trimmed, line_no)?;
            }
            "memory.default_ttl_ms" => {
                cfg.memory.default_ttl_ms = parse_u64(val_trimmed, line_no)?;
            }

            "observability.log_format" => {
                let s = parse_string(val_trimmed, line_no)?;
                cfg.observability.log_format = LogFormat::parse(&s)?;
            }
            "observability.log_level" => {
                let s = parse_string(val_trimmed, line_no)?;
                cfg.observability.log_level = LogLevel::parse(&s)?;
            }
            "observability.metrics_enabled" => {
                cfg.observability.metrics_enabled = parse_bool(val_trimmed, line_no)?;
            }
            "observability.metrics_addr" => {
                cfg.observability.metrics_addr = parse_string(val_trimmed, line_no)?;
            }
            "observability.slow_query_ms" => {
                cfg.observability.slow_query_ms = parse_u64(val_trimmed, line_no)?;
            }

            "backup.default_target" => {
                cfg.backup.default_target = parse_string(val_trimmed, line_no)?;
            }
            "backup.s3_endpoint" => {
                cfg.backup.s3_endpoint = parse_string(val_trimmed, line_no)?;
            }
            "backup.s3_bucket" => {
                cfg.backup.s3_bucket = parse_string(val_trimmed, line_no)?;
            }
            "backup.s3_region" => {
                cfg.backup.s3_region = parse_string(val_trimmed, line_no)?;
            }
            "backup.s3_access_key" => {
                cfg.backup.s3_access_key = parse_string(val_trimmed, line_no)?;
            }
            "backup.s3_secret_key" => {
                cfg.backup.s3_secret_key = parse_string(val_trimmed, line_no)?;
            }
            "backup.chunk_size_kb" => {
                cfg.backup.chunk_size_kb = parse_u32(val_trimmed, line_no)?;
            }
            "backup.chunk_timeout_ms" => {
                cfg.backup.chunk_timeout_ms = parse_u64(val_trimmed, line_no)?;
            }

            "cluster.enabled" => {
                cfg.cluster.enabled = parse_bool(val_trimmed, line_no)?;
            }
            "cluster.peer_addr" => {
                cfg.cluster.peer_addr = parse_string(val_trimmed, line_no)?;
            }
            "cluster.advertise_client_addr" => {
                cfg.cluster.advertise_client_addr = parse_string(val_trimmed, line_no)?;
            }
            "cluster.peers" => {
                let raw = parse_string(val_trimmed, line_no)?;
                cfg.cluster.peers = parse_cluster_peers(&raw, line_no)?;
            }
            "cluster.heartbeat_ms" => {
                cfg.cluster.heartbeat_ms = parse_u64(val_trimmed, line_no)?;
            }
            "cluster.election_timeout_min_ms" => {
                cfg.cluster.election_timeout_min_ms = parse_u64(val_trimmed, line_no)?;
            }
            "cluster.election_timeout_max_ms" => {
                cfg.cluster.election_timeout_max_ms = parse_u64(val_trimmed, line_no)?;
            }
            "cluster.repl_backlog_mb" => {
                cfg.cluster.repl_backlog_mb = parse_u64(val_trimmed, line_no)?;
            }
            "cluster.semisync_timeout_ms" => {
                cfg.cluster.semisync_timeout_ms = parse_u64(val_trimmed, line_no)?;
            }

            _ => {
                return Err(parse_err(
                    line_no,
                    &format!("unknown config key '{full_key}'"),
                ));
            }
        }
    }

    cfg.validate()?;
    Ok(cfg)
}

fn strip_comment(line: &str) -> Result<&str> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return Ok(&line[..i]),
            _ => {}
        }
        i += 1;
    }

    if in_double || in_single {
        return Err(MetatronError::InvalidArgument(
            "unterminated string literal in config".into(),
        ));
    }
    Ok(line)
}

fn parse_string(raw: &str, line_no: usize) -> Result<String> {
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        if inner.contains('\'') {
            return Err(parse_err(line_no, "unexpected quote in literal string"));
        }
        return Ok(inner.to_owned());
    }
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(parse_err(line_no, "expected quoted string"));
    };

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Err(parse_err(line_no, "unescaped quote in basic string"));
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(parse_err(line_no, "trailing backslash in string"));
        };
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            _ => {
                return Err(parse_err(
                    line_no,
                    &format!("unsupported escape sequence '\\{esc}'"),
                ));
            }
        }
    }
    Ok(out)
}

fn parse_bool(raw: &str, line_no: usize) -> Result<bool> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(parse_err(line_no, &format!("expected bool, got '{raw}'"))),
    }
}

fn clean_int(raw: &str, line_no: usize) -> Result<String> {
    if raw.starts_with('_') || raw.ends_with('_') || raw.contains("__") {
        return Err(parse_err(
            line_no,
            &format!("invalid integer literal '{raw}'"),
        ));
    }
    Ok(raw.replace('_', ""))
}

fn parse_u8(raw: &str, line_no: usize) -> Result<u8> {
    clean_int(raw, line_no)?
        .parse::<u8>()
        .map_err(|_| parse_err(line_no, &format!("expected u8, got '{raw}'")))
}

fn parse_u16(raw: &str, line_no: usize) -> Result<u16> {
    clean_int(raw, line_no)?
        .parse::<u16>()
        .map_err(|_| parse_err(line_no, &format!("expected u16, got '{raw}'")))
}

fn parse_u32(raw: &str, line_no: usize) -> Result<u32> {
    clean_int(raw, line_no)?
        .parse::<u32>()
        .map_err(|_| parse_err(line_no, &format!("expected u32, got '{raw}'")))
}

fn parse_u64(raw: &str, line_no: usize) -> Result<u64> {
    clean_int(raw, line_no)?
        .parse::<u64>()
        .map_err(|_| parse_err(line_no, &format!("expected u64, got '{raw}'")))
}

fn parse_cluster_peers(raw: &str, line_no: usize) -> Result<Vec<ClusterPeerConfig>> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let entry = item.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((id_str, addr_str)) = entry.split_once('=') else {
            return Err(parse_err(
                line_no,
                &format!("cluster.peers entry must be 'node_id=host:port', got '{entry}'"),
            ));
        };
        let node_id = id_str
            .trim()
            .parse::<u32>()
            .map_err(|_| parse_err(line_no, &format!("invalid cluster peer node_id '{id_str}'")))?;
        let peer_addr = addr_str.trim().to_owned();
        out.push(ClusterPeerConfig { node_id, peer_addr });
    }
    Ok(out)
}

fn parse_err(line_no: usize, msg: &str) -> MetatronError {
    MetatronError::InvalidArgument(format!("config line {line_no}: {msg}"))
}
