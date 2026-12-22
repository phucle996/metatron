use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use metatron_core::{MetatronError, Result, epoch_millis};
use metatron_wire::{
    BackupRunReq, CtlFrame, CtlOp, ErrResp, RestoreRunReq, WirePayload, read_ctl_frame,
    write_ctl_frame,
};
use serde::Serialize;

use crate::dispatch::{ServerState, collect_ns_list, run_backup, run_restore};

const UDS_POLL_SLEEP: Duration = Duration::from_millis(15);
const UDS_IO_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Serialize)]
struct StatusReport<'a> {
    node_id: u16,
    cores: usize,
    simd: &'a str,
    io_path: &'a str,
    uptime_ms: u64,
    sys_ram_pct: u8,
    cache_admit: bool,
    namespaces: usize,
    kv_ops_total: u64,
    queue_ops_total: u64,
    dedup_cache_hits: u64,
    quota_exceeded_total: u64,
    cache_pressure_skips: u64,
    errors_total: u64,
}

pub struct UdsHandle {
    pub path: PathBuf,
    pub join: JoinHandle<()>,
}

pub fn spawn_uds_listener(
    state: Arc<ServerState>,
    stop_flag: Arc<AtomicBool>,
) -> Result<UdsHandle> {
    let uds_path = state.config.uds_path.clone();
    if let Some(parent) = uds_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if uds_path.exists() {
        let _ = fs::remove_file(&uds_path);
    }

    let listener = UnixListener::bind(&uds_path)?;
    let _ = fs::set_permissions(&uds_path, fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(true)?;

    let cleanup_path = uds_path.clone();
    let join = thread::Builder::new()
        .name(String::from("metatron-uds-ctl"))
        .spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => handle_uds_conn(stream, &state, &stop_flag),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(UDS_POLL_SLEEP);
                    }
                    Err(_) => {
                        thread::sleep(UDS_POLL_SLEEP);
                    }
                }
            }
            let _ = fs::remove_file(&cleanup_path);
        })?;

    Ok(UdsHandle {
        path: uds_path,
        join,
    })
}

fn handle_uds_conn(mut stream: UnixStream, state: &ServerState, stop_flag: &AtomicBool) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(UDS_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(UDS_IO_TIMEOUT));

    while !stop_flag.load(Ordering::Acquire) {
        let frame = match read_ctl_frame(&mut stream) {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(MetatronError::Io(ref e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                continue;
            }
            Err(err) => {
                let payload = ErrResp::from_error(&err).encode().unwrap_or_default();
                let resp = CtlFrame::response(CtlOp::Status, err.code(), payload);
                let _ = write_ctl_frame(&mut stream, &resp);
                let _ = stream.flush();
                break;
            }
        };

        let op = frame.header.op;
        let resp = match dispatch_ctl(state, op, &frame.payload) {
            Ok(payload) => CtlFrame::response(op, 200, payload),
            Err(err) => {
                let payload = ErrResp::from_error(&err).encode().unwrap_or_default();
                CtlFrame::response(op, err.code(), payload)
            }
        };

        if write_ctl_frame(&mut stream, &resp).is_err() {
            break;
        }
        let _ = stream.flush();

        if op == CtlOp::Shutdown {
            break;
        }
    }
}

fn dispatch_ctl(state: &ServerState, op: CtlOp, payload: &[u8]) -> Result<Vec<u8>> {
    match op {
        CtlOp::Status => {
            let snap = state.metrics.snapshot();
            let ns_count = state
                .catalog
                .read()
                .map_err(|_| MetatronError::Internal("catalog lock poisoned".into()))?
                .list()
                .len();
            let simd = match state.hw.simd {
                metatron_core::CpuSimdIsa::Avx512 => "avx512",
                metatron_core::CpuSimdIsa::Avx2 => "avx2",
                metatron_core::CpuSimdIsa::Sse2 => "sse2",
                metatron_core::CpuSimdIsa::Neon => "neon",
                metatron_core::CpuSimdIsa::Scalar => "scalar",
            };
            let io_path = match state.hw.io_path {
                metatron_core::IoPath::IoUring => "io_uring",
                metatron_core::IoPath::Posix => "posix",
            };
            let report = StatusReport {
                node_id: state.config.node_id,
                cores: state.shards.len(),
                simd,
                io_path,
                uptime_ms: epoch_millis().saturating_sub(state.boot_ms),
                sys_ram_pct: state.pressure.used_pct(),
                cache_admit: state.pressure.cache_admit(),
                namespaces: ns_count,
                kv_ops_total: snap.kv_ops_total,
                queue_ops_total: snap.queue_ops_total,
                dedup_cache_hits: snap.dedup_cache_hits,
                quota_exceeded_total: snap.quota_exceeded_total,
                cache_pressure_skips: snap.cache_pressure_skips,
                errors_total: snap.errors_total,
            };
            serde_json::to_vec(&report).map_err(|e| MetatronError::Internal(e.to_string()))
        }
        CtlOp::NsList => collect_ns_list(state)?.encode(),
        CtlOp::SlowLog => {
            let entries = state
                .slowlog
                .read()
                .map_err(|_| MetatronError::Internal("slowlog lock poisoned".into()))?
                .entries();
            serde_json::to_vec(&entries).map_err(|e| MetatronError::Internal(e.to_string()))
        }
        CtlOp::Backup => {
            let req = if payload.is_empty() {
                BackupRunReq {
                    name: String::from("ctl-backup"),
                    target: state.config.backup.default_target.clone(),
                    ns_id: None,
                }
            } else {
                BackupRunReq::decode(payload)?
            };
            let summary = run_backup(state, &req)?;
            serde_json::to_vec(&summary).map_err(|e| MetatronError::Internal(e.to_string()))
        }
        CtlOp::Restore => {
            let req = match RestoreRunReq::decode(payload) {
                Ok(r) => r,
                Err(_) => {
                    let source = std::str::from_utf8(payload)
                        .map_err(|_| {
                            MetatronError::InvalidArgument("invalid restore request payload".into())
                        })?
                        .trim()
                        .to_owned();
                    RestoreRunReq {
                        source,
                        ns_id: None,
                    }
                }
            };
            let restored = run_restore(state, &req)?;
            Ok(format!("restored={restored}").into_bytes())
        }
        CtlOp::Shutdown => {
            state.shutdown_flag.store(true, Ordering::Release);
            Ok(b"shutting down".to_vec())
        }
    }
}
