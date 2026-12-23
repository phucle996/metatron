use std::fs;
use std::path::PathBuf;

use metatron_core::MetatronError;

use crate::{LogFormat, LogLevel, MetatronConfig, from_file, from_toml_str};

#[test]
fn defaults_and_full_toml() {
    let def = MetatronConfig::default();
    assert!(def.validate().is_ok());
    assert_eq!(def.memory.high_watermark_pct, 90);
    assert_eq!(def.memory.low_watermark_pct, 85);
    assert_eq!(def.memory.queue_reserve_pct, 10);
    assert_eq!(def.memory.kernel_commit_pct, 5);
    assert_eq!(def.memory.probe_interval_ms, 2_000);
    assert_eq!(def.memory.default_ns_ram_mb, 256);
    assert_eq!(def.memory.default_ttl_ms, 300_000);
    assert!(!def.observability.metrics_enabled);

    let toml = r#"
node_id = 42
data_dir = "/srv/metatron" # inline comment
listen_addr = "0.0.0.0:7420"
uds_path = '/run/metatron.sock'
root_password = "s#cret\"pass"

[tls]
cert_path = "/etc/metatron/server.crt"
key_path = "/etc/metatron/server.key"
ca_cert_path = "/etc/metatron/ca.crt"
require_client_cert = true

[memory]
high_watermark_pct = 92
low_watermark_pct = 80
queue_reserve_pct = 15
kernel_commit_pct = 8
probe_interval_ms = 1_500
default_ns_ram_mb = 512
default_ttl_ms = 600_000

[observability]
log_format = "text"
log_level = "debug"
metrics_enabled = true
metrics_addr = "127.0.0.1:9100"
slow_query_ms = 25

[backup]
default_target = "s3"
s3_endpoint = "https://s3.internal"
s3_bucket = "metatron-wal"
s3_region = "ap-southeast-1"
s3_access_key = "AKIA"
s3_secret_key = "vseal:v1:abc"
chunk_size_kb = 8_192
chunk_timeout_ms = 45_000

[cluster]
enabled = true
peer_addr = "127.0.0.1:7520"
advertise_client_addr = "10.0.0.1:7420"
peers = "1=10.0.0.1:7520,2=10.0.0.2:7520,3=10.0.0.3:7520"
heartbeat_ms = 40
election_timeout_min_ms = 180
election_timeout_max_ms = 360
repl_backlog_mb = 128
semisync_timeout_ms = 1_500
"#;

    let cfg = from_toml_str(toml).unwrap();
    assert_eq!(cfg.node_id, 42);
    assert_eq!(cfg.data_dir, PathBuf::from("/srv/metatron"));
    assert_eq!(cfg.root_password, "s#cret\"pass");
    assert!(cfg.tls.as_ref().unwrap().require_client_cert);
    assert_eq!(cfg.memory.high_watermark_pct, 92);
    assert_eq!(cfg.memory.default_ttl_ms, 600_000);
    assert_eq!(cfg.observability.log_format, LogFormat::Text);
    assert_eq!(cfg.observability.log_level, LogLevel::Debug);
    assert!(cfg.observability.metrics_enabled);
    assert_eq!(cfg.backup.chunk_size_kb, 8192);
    assert!(cfg.cluster.enabled);
    assert_eq!(cfg.cluster.peers.len(), 3);
    assert_eq!(cfg.cluster.peers[1].node_id, 2);
    assert_eq!(cfg.cluster.repl_backlog_mb, 128);

    let tmp = std::env::temp_dir().join(format!("metatron-cfg-{}.toml", std::process::id()));
    fs::write(&tmp, toml).unwrap();
    assert_eq!(from_file(&tmp).unwrap(), cfg);
    let _ = fs::remove_file(&tmp);
}

#[test]
fn rejects_core_keys_and_invalid_bounds() {
    for forbidden in [
        "cores = 4",
        "worker_cores = 8",
        "num_cores = 2",
        "worker_threads = 16",
        "[memory]\nworker_cores = 4",
    ] {
        assert!(matches!(
            from_toml_str(forbidden),
            Err(MetatronError::InvalidArgument(_))
        ));
    }

    for bad in [
        "[memory]\nhigh_watermark_pct = 99",
        "[memory]\nlow_watermark_pct = 90\nhigh_watermark_pct = 90",
        "[memory]\nqueue_reserve_pct = 0",
        "[memory]\nqueue_reserve_pct = 51",
        "[memory]\nkernel_commit_pct = 0",
        "[memory]\nkernel_commit_pct = 21",
        "[memory]\ndefault_ttl_ms = 0",
        "unknown_key = 1",
        "[unknown]\na = 1",
        "node_id = 1\nnode_id = 2",
    ] {
        assert!(matches!(
            from_toml_str(bad),
            Err(MetatronError::InvalidArgument(_))
        ));
    }
}
