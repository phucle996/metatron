use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Instant;

use metatron_backup::{
    BackupChunkConfig, BackupSummary, DEFAULT_ZSTD_LEVEL, S3Config, backup_to_s3,
    read_local_backup, restore_from_s3, write_local_backup,
};
use metatron_config::MetatronConfig;
use metatron_core::{
    CLUSTER_SLOTS, FLAG_ANALYZE, FLAG_CACHE_SKIPPED_PRESSURE, FLAG_CHUNK_END, FLAG_CHUNK_MORE,
    FLAG_CRC32C, FLAG_DEDUP_CACHE_HIT, FLAG_PERF, FLAG_READ_REPLICA, HardwareProfile, MTR1_MAGIC,
    MTR1_MAX_FRAME_LEN, MTR1_VERSION, MetatronError, MtrOp, NamespaceSpec, NsId, PermMask, Result,
    SYSTEM_NS_ID, epoch_millis, route_key_core, route_key_slot, route_queue_core, route_queue_slot,
};
use metatron_engine::{SnapshotItem, eval_bitop};
use metatron_identity::{AuthSession, IdentityStore, SecretSealer, require_perm};
use metatron_mem::MemoryPressureMonitor;
use metatron_observability::{
    ActiveOpProbe, AnalyzeReport, MetricsRegistry, PmuMode, SlowQueryRing,
};
use metatron_raft::MetaCommand;
use metatron_wire::{
    AuthReq, AuthResp, BackupRunReq, BitCountReq, BitCountResp, BitGetReq, BitMaskReq, BitMaskResp,
    BitOpReq, BitOpResp, BitPosReq, BitPosResp, BitSetReq, BoolResp, CasReq, CasResp,
    ClusterJoinReq, ClusterLeaveReq, ClusterNodeEndpoint, ClusterNodeStatus, ClusterPromoteReq,
    ClusterSlotsResp, ClusterStatusResp, ErrResp, HDelReq, HGetReq, HSetReq, IncrReq, IncrResp,
    KeyReq, LeaseAcquireReq, LeaseReleaseReq, LeaseRenewReq, LeaseResp, MGetReq, MGetResp, MSetReq,
    MtrFrame, MtrHeader, NsCreateReq, NsDropReq, NsListResp, NsStatsResp, QAckReq, QAckResp,
    QDlqItem, QDlqPeekReq, QDlqPeekResp, QDlqRequeueReq, QEnqueueReq, QEnqueueResp, QLeaseJobReq,
    QLeaseJobResp, QNackReq, QStatsReq, QStatsResp, RateLimitReq, RateLimitResp, ReplStatusResp,
    RestoreRunReq, SetReq, TouchReq, TtlResp, UserGrantReq, UserRevokeReq, ValueResp, WirePayload,
    ZAddReq, ZRangeReq, ZRangeResp, ZRemReq,
};

use crate::catalog::NsCatalog;
use crate::cluster::ClusterCoordinator;
use crate::shard_host::{ProbeKind, ShardCommand, ShardHandle, ShardResponse};

pub struct ServerState {
    pub shards: Vec<ShardHandle>,
    pub identity: RwLock<IdentityStore>,
    pub catalog: RwLock<NsCatalog>,
    pub pressure: Arc<MemoryPressureMonitor>,
    pub metrics: Arc<MetricsRegistry>,
    pub slowlog: Arc<RwLock<SlowQueryRing>>,
    pub config: MetatronConfig,
    pub hw: HardwareProfile,
    pub sealer: SecretSealer,
    pub cluster: OnceLock<Arc<ClusterCoordinator>>,
    pub shutdown_flag: Arc<AtomicBool>,
    pub boot_ms: u64,
    pub slowlog_threshold_us: u64,
}

impl ServerState {
    pub fn cluster_slot_init(&self, coord: Arc<ClusterCoordinator>) {
        let _ = self.cluster.set(coord);
    }
}

#[derive(Debug, Default)]
pub struct SessionState {
    pub auth: Option<AuthSession>,
}

struct DispatchOutcome {
    frame: MtrFrame,
    owner_core: usize,
    key_preview: Vec<u8>,
    is_error: bool,
}

pub fn dispatch_frame(
    state: &ServerState,
    session: &mut SessionState,
    frame: MtrFrame,
) -> Vec<MtrFrame> {
    let start = Instant::now();
    let req_id = frame.header.req_id;
    let req_ns = frame.header.ns_id;
    let opcode = frame.header.opcode;
    let req_flags = frame.header.flags;
    let bytes_in = frame.payload.len() as u64;

    let outcome = match dispatch_inner(state, session, frame) {
        Ok(out) => out,
        Err((err, owner_core, key_preview)) => {
            let payload = ErrResp::from_error(&err).encode().unwrap_or_default();
            DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Err, req_flags & FLAG_CRC32C, req_id, req_ns, payload),
                owner_core,
                key_preview,
                is_error: true,
            }
        }
    };

    let elapsed_us = start.elapsed().as_micros() as u64;
    let shard_metrics = state.metrics.shard(outcome.owner_core);
    shard_metrics
        .bytes_in
        .fetch_add(bytes_in, Ordering::Relaxed);
    shard_metrics
        .bytes_out
        .fetch_add(outcome.frame.payload.len() as u64, Ordering::Relaxed);
    if outcome.is_error {
        shard_metrics.errors_total.fetch_add(1, Ordering::Relaxed);
    }
    shard_metrics.record_latency_us(elapsed_us);

    if elapsed_us >= state.slowlog_threshold_us
        && let Ok(mut sl) = state.slowlog.write()
    {
        sl.record(
            NsId(req_ns),
            outcome.owner_core as u16,
            opcode as u16,
            elapsed_us,
            &outcome.key_preview,
        );
    }

    chunk_response_frames(outcome.frame)
}

fn dispatch_inner(
    state: &ServerState,
    session: &mut SessionState,
    frame: MtrFrame,
) -> std::result::Result<DispatchOutcome, (MetatronError, usize, Vec<u8>)> {
    let hdr = frame.header;
    let req_id = hdr.req_id;
    let req_ns = NsId(hdr.ns_id);
    let base_flags = hdr.flags & FLAG_CRC32C;
    let probe_flags = hdr.flags & (FLAG_ANALYZE | FLAG_PERF);

    if hdr.opcode == MtrOp::Ping {
        let mut resp_payload = Vec::new();
        let mut resp_flags = base_flags;
        if probe_flags != 0 {
            let auth = session.auth.as_ref().ok_or_else(|| {
                (
                    MetatronError::AuthFailed("authentication required for analyze/perf".into()),
                    0,
                    Vec::new(),
                )
            })?;
            let probe_kind = check_probe_perms(auth, hdr.flags).map_err(|e| (e, 0, Vec::new()))?;
            let report = match probe_kind {
                ProbeKind::Perf => ActiveOpProbe::perf(0).finish_report(),
                ProbeKind::Shallow => ActiveOpProbe::shallow(0).finish_report(),
                ProbeKind::None => AnalyzeReport::default(),
            };
            resp_payload = report.encode().to_vec();
            resp_flags |= probe_flags;
        }
        return Ok(DispatchOutcome {
            frame: MtrFrame::new(MtrOp::Pong, resp_flags, req_id, hdr.ns_id, resp_payload),
            owner_core: 0,
            key_preview: Vec::new(),
            is_error: false,
        });
    }

    if hdr.opcode == MtrOp::Auth {
        let req = AuthReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
        let ns_exists = state
            .catalog
            .read()
            .map_err(|_| {
                (
                    MetatronError::Internal("catalog lock poisoned".into()),
                    0,
                    Vec::new(),
                )
            })?
            .get(req_ns)
            .is_some();
        let auth_session = state
            .identity
            .read()
            .map_err(|_| {
                (
                    MetatronError::Internal("identity lock poisoned".into()),
                    0,
                    Vec::new(),
                )
            })?
            .authenticate(req_ns, &req.username, &req.password)
            .map_err(|e| (e, 0, Vec::new()))?;
        if !ns_exists {
            return Err((MetatronError::NamespaceNotFound(req_ns.0), 0, Vec::new()));
        }
        let resp = AuthResp {
            ns_id: auth_session.ns_id,
            perms: auth_session.perms,
        };
        session.auth = Some(auth_session);
        let payload = resp.encode().map_err(|e| (e, 0, Vec::new()))?;
        return Ok(DispatchOutcome {
            frame: MtrFrame::new(MtrOp::Ok, base_flags, req_id, hdr.ns_id, payload),
            owner_core: 0,
            key_preview: Vec::new(),
            is_error: false,
        });
    }

    let auth = session.auth.as_ref().ok_or_else(|| {
        (
            MetatronError::AuthFailed("authentication required".into()),
            0,
            Vec::new(),
        )
    })?;

    if req_ns != auth.ns_id {
        return Err((
            MetatronError::PermissionDenied(format!(
                "frame ns_id {} does not match authenticated ns {}",
                req_ns.0, auth.ns_id.0
            )),
            0,
            Vec::new(),
        ));
    }

    let probe_kind = check_probe_perms(auth, hdr.flags).map_err(|e| (e, 0, Vec::new()))?;
    let resp_flags_base = base_flags | probe_flags;

    let req_perm = required_perm_for_op(hdr.opcode).map_err(|e| (e, 0, Vec::new()))?;
    require_perm(auth, req_perm).map_err(|e| (e, 0, Vec::new()))?;

    let n_shards = state.shards.len();

    match hdr.opcode {
        MtrOp::NsCreate => {
            ensure_system_ns(auth).map_err(|e| (e, 0, Vec::new()))?;
            let req = NsCreateReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            req.spec.validate().map_err(|e| (e, 0, Vec::new()))?;
            if let Some(cluster) = state.cluster.get() {
                cluster
                    .propose_and_wait(
                        state,
                        MetaCommand::CreateNamespace {
                            spec: req.spec.clone(),
                            replication_mode: req.replication_mode,
                            replication_factor: req.replication_factor,
                        },
                    )
                    .map_err(|e| (e, 0, Vec::new()))?;
            } else {
                {
                    let mut cat = state.catalog.write().map_err(|_| {
                        (
                            MetatronError::Internal("catalog lock poisoned".into()),
                            0,
                            Vec::new(),
                        )
                    })?;
                    cat.insert(req.spec.clone())
                        .map_err(|e| (e, 0, Vec::new()))?;
                }
                let mut registered_cores = Vec::with_capacity(n_shards);
                for shard in &state.shards {
                    match shard.call(
                        ShardCommand::RegisterNamespace(req.spec.clone()),
                        ProbeKind::None,
                    ) {
                        Ok(sr) => match sr.result {
                            Ok(_) => registered_cores.push(shard.core_id()),
                            Err(e) => {
                                rollback_ns_create(state, req.spec.ns_id, &registered_cores);
                                return Err((e, shard.core_id(), Vec::new()));
                            }
                        },
                        Err(e) => {
                            rollback_ns_create(state, req.spec.ns_id, &registered_cores);
                            return Err((e, shard.core_id(), Vec::new()));
                        }
                    }
                }
            }
            let payload = BoolResp {
                ok: true,
                analyze_bytes: None,
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: req.spec.name.into_bytes(),
                is_error: false,
            })
        }
        MtrOp::NsDrop => {
            ensure_system_ns(auth).map_err(|e| (e, 0, Vec::new()))?;
            let req = NsDropReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            if let Some(cluster) = state.cluster.get() {
                cluster
                    .propose_and_wait(state, MetaCommand::DropNamespace { ns_id: req.ns_id.0 })
                    .map_err(|e| (e, 0, Vec::new()))?;
            } else {
                {
                    let mut cat = state.catalog.write().map_err(|_| {
                        (
                            MetatronError::Internal("catalog lock poisoned".into()),
                            0,
                            Vec::new(),
                        )
                    })?;
                    cat.remove(req.ns_id).map_err(|e| (e, 0, Vec::new()))?;
                }
                for shard in &state.shards {
                    let sr = shard
                        .call(ShardCommand::DropNamespace(req.ns_id), ProbeKind::None)
                        .map_err(|e| (e, shard.core_id(), Vec::new()))?;
                    sr.result.map_err(|e| (e, shard.core_id(), Vec::new()))?;
                }
            }
            let payload = BoolResp {
                ok: true,
                analyze_bytes: None,
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::NsList => {
            let list = collect_ns_list(state).map_err(|e| (e, 0, Vec::new()))?;
            let payload = list.encode().map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::NsStats => {
            let stats = collect_ns_stats(state, req_ns).map_err(|e| (e, 0, Vec::new()))?;
            let payload = stats.encode().map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::UserGrant => {
            let req = UserGrantReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            if auth.ns_id != SYSTEM_NS_ID && req.ns_id != auth.ns_id {
                return Err((
                    MetatronError::PermissionDenied(
                        "cross-namespace user grant requires system namespace admin".into(),
                    ),
                    0,
                    Vec::new(),
                ));
            }
            if let Some(cluster) = state.cluster.get() {
                let (password_salt, password_hash) = if let Some(ref pw) = req.password {
                    let (s, h) =
                        IdentityStore::hash_password_parts(pw).map_err(|e| (e, 0, Vec::new()))?;
                    (Some(s.to_vec()), Some(h.to_vec()))
                } else {
                    let existing = state
                        .identity
                        .read()
                        .map_err(|_| {
                            (
                                MetatronError::Internal("identity lock poisoned".into()),
                                0,
                                Vec::new(),
                            )
                        })?
                        .export_user(&req.username)
                        .cloned();
                    match existing {
                        Some(u) => (Some(u.salt.to_vec()), Some(u.pass_hash.to_vec())),
                        None => {
                            return Err((
                                MetatronError::InvalidArgument(
                                    "password is required when creating a new user".into(),
                                ),
                                0,
                                Vec::new(),
                            ));
                        }
                    }
                };
                cluster
                    .propose_and_wait(
                        state,
                        MetaCommand::UpsertUserGrant {
                            username: req.username.clone(),
                            password_salt,
                            password_hash,
                            ns_id: req.ns_id.0,
                            perms: req.perms,
                        },
                    )
                    .map_err(|e| (e, 0, Vec::new()))?;
            } else {
                let mut id_store = state.identity.write().map_err(|_| {
                    (
                        MetatronError::Internal("identity lock poisoned".into()),
                        0,
                        Vec::new(),
                    )
                })?;
                id_store
                    .upsert_user_grant(&req.username, req.password.as_deref(), req.ns_id, req.perms)
                    .map_err(|e| (e, 0, Vec::new()))?;
            }
            let payload = BoolResp {
                ok: true,
                analyze_bytes: None,
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: req.username.into_bytes(),
                is_error: false,
            })
        }
        MtrOp::UserRevoke => {
            let req = UserRevokeReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            if auth.ns_id != SYSTEM_NS_ID && req.ns_id != auth.ns_id {
                return Err((
                    MetatronError::PermissionDenied(
                        "cross-namespace user revoke requires system namespace admin".into(),
                    ),
                    0,
                    Vec::new(),
                ));
            }
            if let Some(cluster) = state.cluster.get() {
                cluster
                    .propose_and_wait(
                        state,
                        MetaCommand::RevokeUserGrant {
                            username: req.username.clone(),
                            ns_id: req.ns_id.0,
                        },
                    )
                    .map_err(|e| (e, 0, Vec::new()))?;
            } else {
                let mut id_store = state.identity.write().map_err(|_| {
                    (
                        MetatronError::Internal("identity lock poisoned".into()),
                        0,
                        Vec::new(),
                    )
                })?;
                id_store
                    .revoke_user_grant(&req.username, req.ns_id)
                    .map_err(|e| (e, 0, Vec::new()))?;
            }
            let payload = BoolResp {
                ok: true,
                analyze_bytes: None,
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: req.username.into_bytes(),
                is_error: false,
            })
        }
        MtrOp::SlowLog => {
            let entries = state
                .slowlog
                .read()
                .map_err(|_| {
                    (
                        MetatronError::Internal("slowlog lock poisoned".into()),
                        0,
                        Vec::new(),
                    )
                })?
                .entries();
            let payload = serde_json::to_vec(&entries)
                .map_err(|e| (MetatronError::Internal(e.to_string()), 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::BackupRun => {
            let mut req = BackupRunReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            if auth.ns_id != SYSTEM_NS_ID {
                if let Some(target_ns) = req.ns_id
                    && target_ns != auth.ns_id
                {
                    return Err((
                        MetatronError::PermissionDenied(
                            "cross-namespace backup requires system namespace".into(),
                        ),
                        0,
                        Vec::new(),
                    ));
                }
                req.ns_id = Some(auth.ns_id);
            }
            let summary = run_backup(state, &req).map_err(|e| (e, 0, Vec::new()))?;
            let payload = serde_json::to_vec(&summary)
                .map_err(|e| (MetatronError::Internal(e.to_string()), 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: req.name.into_bytes(),
                is_error: false,
            })
        }
        MtrOp::RestoreRun => {
            let mut req = RestoreRunReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            if auth.ns_id != SYSTEM_NS_ID {
                if let Some(target_ns) = req.ns_id
                    && target_ns != auth.ns_id
                {
                    return Err((
                        MetatronError::PermissionDenied(
                            "cross-namespace restore requires system namespace".into(),
                        ),
                        0,
                        Vec::new(),
                    ));
                }
                req.ns_id = Some(auth.ns_id);
            }
            let _ = run_restore(state, &req).map_err(|e| (e, 0, Vec::new()))?;
            let payload = BoolResp {
                ok: true,
                analyze_bytes: None,
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: req.source.into_bytes(),
                is_error: false,
            })
        }
        MtrOp::Get => {
            let req = KeyReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, false, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::Get {
                        ns_id: req_ns,
                        key: req.key,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Value(value) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let payload = ValueResp {
                value,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::Set => {
            let req = SetReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::Set {
                        ns_id: req_ns,
                        key: req.key,
                        value: req.value,
                        ttl_ms: req.ttl_ms,
                        pinned: req.pinned,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::MGet => {
            let req = MGetReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            for key in &req.keys {
                check_key_route(state, req_ns, key, false, hdr.flags)
                    .map_err(|e| (e, 0, key.clone()))?;
            }
            let total = req.keys.len();
            let mut per_core: Vec<(Vec<usize>, Vec<Vec<u8>>)> =
                (0..n_shards).map(|_| (Vec::new(), Vec::new())).collect();
            for (idx, key) in req.keys.into_iter().enumerate() {
                let owner = route_key_core(req_ns, &key, n_shards);
                per_core[owner].0.push(idx);
                per_core[owner].1.push(key);
            }

            let mut pending = Vec::new();
            for (core_id, (indices, keys)) in per_core.into_iter().enumerate() {
                if keys.is_empty() {
                    continue;
                }
                let rx = state.shards[core_id]
                    .submit(
                        ShardCommand::MGetBatch {
                            ns_id: req_ns,
                            keys,
                        },
                        probe_kind,
                    )
                    .map_err(|e| (e, core_id, Vec::new()))?;
                pending.push((core_id, indices, rx));
            }

            let touched = pending.len();
            let mut values = vec![None; total];
            let mut merged: Option<AnalyzeReport> = None;

            for (core_id, indices, rx) in pending {
                let sr = rx.recv().map_err(|_| {
                    (
                        MetatronError::Busy(format!("shard {core_id} closed reply channel")),
                        core_id,
                        Vec::new(),
                    )
                })?;
                let ShardResponse::Values(batch) =
                    sr.result.map_err(|e| (e, core_id, Vec::new()))?
                else {
                    return Err((unexpected_resp(), core_id, Vec::new()));
                };
                for (orig_idx, val) in indices.into_iter().zip(batch) {
                    values[orig_idx] = val;
                }
                merge_analyze(&mut merged, sr.analyze, touched > 1);
            }

            let payload = MGetResp {
                values,
                analyze_bytes: encode_analyze(merged),
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::MSet => {
            let req = MSetReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            for item in &req.items {
                check_key_route(state, req_ns, &item.key, true, hdr.flags)
                    .map_err(|e| (e, 0, item.key.clone()))?;
            }
            let mut per_core: Vec<Vec<SetReq>> = (0..n_shards).map(|_| Vec::new()).collect();
            for item in req.items {
                let owner = route_key_core(req_ns, &item.key, n_shards);
                per_core[owner].push(item);
            }

            let mut pending = Vec::new();
            for (core_id, items) in per_core.into_iter().enumerate() {
                if items.is_empty() {
                    continue;
                }
                let rx = state.shards[core_id]
                    .submit(
                        ShardCommand::MSetBatch {
                            ns_id: req_ns,
                            items,
                        },
                        probe_kind,
                    )
                    .map_err(|e| (e, core_id, Vec::new()))?;
                pending.push((core_id, rx));
            }

            let touched = pending.len();
            let mut merged: Option<AnalyzeReport> = None;
            for (core_id, rx) in pending {
                let sr = rx.recv().map_err(|_| {
                    (
                        MetatronError::Busy(format!("shard {core_id} closed reply channel")),
                        core_id,
                        Vec::new(),
                    )
                })?;
                let _ = sr.result.map_err(|e| (e, core_id, Vec::new()))?;
                replicate_if_durable(state, req_ns, core_id)
                    .map_err(|e| (e, core_id, Vec::new()))?;
                merge_analyze(&mut merged, sr.analyze, touched > 1);
            }

            let payload = BoolResp {
                ok: true,
                analyze_bytes: encode_analyze(merged),
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::Del => {
            let req = KeyReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::Del {
                        ns_id: req_ns,
                        key: req.key,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::Cas => {
            let req = CasReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::Cas {
                        ns_id: req_ns,
                        key: req.key,
                        expected: req.expected,
                        new_value: req.new_value,
                        ttl_ms: req.ttl_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(swapped) =
                sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = CasResp {
                swapped,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::Incr => {
            let req = IncrReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::Incr {
                        ns_id: req_ns,
                        key: req.key,
                        delta: req.delta,
                        ttl_ms: req.ttl_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Incr(value) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = IncrResp {
                value,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::Ttl => {
            let req = KeyReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, false, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::Ttl {
                        ns_id: req_ns,
                        key: req.key,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Ttl(opt_ms) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let ttl_ms = match opt_ms {
                None => -2,
                Some(0) => -1,
                Some(ms) => ms.min(i64::MAX as u64) as i64,
            };
            let payload = TtlResp { ttl_ms }
                .encode()
                .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::Touch => {
            let req = TouchReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::Touch {
                        ns_id: req_ns,
                        key: req.key,
                        ttl_ms: req.ttl_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::RateLimit => {
            let req = RateLimitReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::RateLimit {
                        ns_id: req_ns,
                        key: req.key,
                        limit: u64::from(req.limit),
                        window_ms: req.window_ms,
                        cost: u64::from(req.cost),
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::RateLimit(out) =
                sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = RateLimitResp {
                allowed: out.allowed,
                remaining: out.remaining.min(u64::from(u32::MAX)) as u32,
                retry_after_ms: out.retry_after_ms,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::LeaseAcquire => {
            let req = LeaseAcquireReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::LeaseAcquire {
                        ns_id: req_ns,
                        key: req.key,
                        owner: req.owner,
                        ttl_ms: req.ttl_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Lease(out) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = LeaseResp {
                acquired: out.acquired,
                fencing_token: out.fencing_token,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::LeaseRenew => {
            let req = LeaseRenewReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::LeaseRenew {
                        ns_id: req_ns,
                        key: req.key,
                        owner: req.owner,
                        fencing_token: req.fencing_token,
                        ttl_ms: req.ttl_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Lease(out) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = LeaseResp {
                acquired: out.acquired,
                fencing_token: out.fencing_token,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::LeaseRelease => {
            let req = LeaseReleaseReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::LeaseRelease {
                        ns_id: req_ns,
                        key: req.key,
                        owner: req.owner,
                        fencing_token: req.fencing_token,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::HGet => {
            let req = HGetReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, false, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::HGet {
                        ns_id: req_ns,
                        key: req.key,
                        field: req.field,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Value(value) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let payload = ValueResp {
                value,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::HSet => {
            let req = HSetReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::HSet {
                        ns_id: req_ns,
                        key: req.key,
                        field: req.field,
                        value: req.value,
                        ttl_ms: req.ttl_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::HDel => {
            let req = HDelReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::HDel {
                        ns_id: req_ns,
                        key: req.key,
                        field: req.field,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::ZAdd => {
            let req = ZAddReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::ZAdd {
                        ns_id: req_ns,
                        key: req.key,
                        score: req.score,
                        member: req.member,
                        ttl_ms: req.ttl_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::ZRange => {
            let req = ZRangeReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, false, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::ZRange {
                        ns_id: req_ns,
                        key: req.key,
                        start: i64::from(req.start),
                        stop: i64::from(req.stop),
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::ZRange(items) =
                sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let payload = ZRangeResp {
                items,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::ZRem => {
            let req = ZRemReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::ZRem {
                        ns_id: req_ns,
                        key: req.key,
                        member: req.member,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::BitSet => {
            let req = BitSetReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::BitSet {
                        ns_id: req_ns,
                        key: req.key,
                        bit_offset: req.bit_offset,
                        value: req.value,
                        ttl_ms: req.ttl_ms,
                        pinned: req.pinned,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(prev) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok: prev,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::BitGet => {
            let req = BitGetReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, false, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::BitGet {
                        ns_id: req_ns,
                        key: req.key,
                        bit_offset: req.bit_offset,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(bit) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let payload = BoolResp {
                ok: bit,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::BitCount => {
            let req = BitCountReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, false, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::BitCount {
                        ns_id: req_ns,
                        key: req.key,
                        start_byte: req.start_byte,
                        end_byte: req.end_byte,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::BitCount(count) =
                sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let payload = BitCountResp {
                count,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::BitPos => {
            let req = BitPosReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, false, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::BitPos {
                        ns_id: req_ns,
                        key: req.key,
                        bit: req.bit,
                        start_byte: req.start_byte,
                        end_byte: req.end_byte,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::BitPos(pos) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let payload = BitPosResp {
                pos: pos.map_or(-1, |v| v as i64),
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::BitMask => {
            let req = BitMaskReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.key, true, hdr.flags)
                .map_err(|e| (e, 0, req.key.clone()))?;
            let owner = route_key_core(req_ns, &req.key, n_shards);
            let preview = req.key.clone();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::BitMask {
                        ns_id: req_ns,
                        key: req.key,
                        byte_offset: req.byte_offset,
                        op: req.op,
                        mask: req.mask,
                        ttl_ms: req.ttl_ms,
                        pinned: req.pinned,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::BitMask(out) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BitMaskResp {
                previous: out.previous,
                current: out.current,
                popcount: out.popcount,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::BitOp => {
            let req = BitOpReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_key_route(state, req_ns, &req.dst_key, true, hdr.flags)
                .map_err(|e| (e, 0, req.dst_key.clone()))?;
            let dst_owner = route_key_core(req_ns, &req.dst_key, n_shards);
            let preview = req.dst_key.clone();
            let total = req.src_keys.len();
            if total == 0 {
                return Err((
                    MetatronError::InvalidArgument("bitop requires at least one source key".into()),
                    dst_owner,
                    preview,
                ));
            }
            let mut per_core: Vec<(Vec<usize>, Vec<Vec<u8>>)> =
                (0..n_shards).map(|_| (Vec::new(), Vec::new())).collect();
            for (idx, key) in req.src_keys.into_iter().enumerate() {
                let owner = route_key_core(req_ns, &key, n_shards);
                per_core[owner].0.push(idx);
                per_core[owner].1.push(key);
            }

            let mut pending = Vec::new();
            for (core_id, (indices, keys)) in per_core.into_iter().enumerate() {
                if keys.is_empty() {
                    continue;
                }
                let rx = state.shards[core_id]
                    .submit(
                        ShardCommand::BitRawGetBatch {
                            ns_id: req_ns,
                            keys,
                        },
                        probe_kind,
                    )
                    .map_err(|e| (e, core_id, preview.clone()))?;
                pending.push((core_id, indices, rx));
            }

            let mut raw_sources: Vec<Vec<u8>> = vec![Vec::new(); total];
            let mut merged: Option<AnalyzeReport> = None;
            let mut cross_core = false;

            for (core_id, indices, rx) in pending {
                if core_id != dst_owner {
                    cross_core = true;
                }
                let sr = rx.recv().map_err(|_| {
                    (
                        MetatronError::Busy(format!("shard {core_id} closed reply channel")),
                        core_id,
                        preview.clone(),
                    )
                })?;
                let ShardResponse::BitRawBatch(batch) =
                    sr.result.map_err(|e| (e, core_id, preview.clone()))?
                else {
                    return Err((unexpected_resp(), core_id, preview));
                };
                for (orig_idx, buf) in indices.into_iter().zip(batch) {
                    raw_sources[orig_idx] = buf;
                }
                merge_analyze(&mut merged, sr.analyze, cross_core);
            }

            let refs: Vec<&[u8]> = raw_sources.iter().map(Vec::as_slice).collect();
            let result_bytes =
                eval_bitop(req.op, &refs).map_err(|e| (e, dst_owner, preview.clone()))?;
            let sr = state.shards[dst_owner]
                .call(
                    ShardCommand::BitStoreRaw {
                        ns_id: req_ns,
                        key: req.dst_key,
                        bytes: result_bytes,
                        ttl_ms: req.ttl_ms,
                        pinned: req.pinned,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, dst_owner, preview.clone()))?;
            let ShardResponse::BitStore { byte_len, popcount } =
                sr.result.map_err(|e| (e, dst_owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), dst_owner, preview));
            };
            replicate_if_durable(state, req_ns, dst_owner)
                .map_err(|e| (e, dst_owner, preview.clone()))?;
            merge_analyze(&mut merged, sr.analyze, cross_core);

            let payload = BitOpResp {
                byte_len,
                popcount,
                analyze_bytes: encode_analyze(merged),
            }
            .encode()
            .map_err(|e| (e, dst_owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: dst_owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::QEnqueue => {
            let req = QEnqueueReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_queue_route(state, req_ns, &req.queue, true, hdr.flags)
                .map_err(|e| (e, 0, req.queue.as_bytes().to_vec()))?;
            let owner = route_queue_core(req_ns, req.queue.as_bytes(), n_shards);
            let preview = req.queue.as_bytes().to_vec();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::QEnqueue {
                        ns_id: req_ns,
                        queue: req.queue,
                        dedup_key: req.dedup_key,
                        priority: req.priority,
                        delay_ms: req.delay_ms,
                        max_retries: u32::from(req.max_retries),
                        payload: req.payload,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::QEnqueue(out) =
                sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let mut flags = resp_flags_base;
            if out.dedup_cache_hit {
                flags |= FLAG_DEDUP_CACHE_HIT;
            }
            let payload = QEnqueueResp {
                job_id: out.job_id,
                dedup_cache_hit: out.dedup_cache_hit,
                cached_result: out.cached_result,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, flags, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::QLeaseJob => {
            let req = QLeaseJobReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_queue_route(state, req_ns, &req.queue, true, hdr.flags)
                .map_err(|e| (e, 0, req.queue.as_bytes().to_vec()))?;
            let owner = route_queue_core(req_ns, req.queue.as_bytes(), n_shards);
            let preview = req.queue.as_bytes().to_vec();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::QLeaseJob {
                        ns_id: req_ns,
                        queue: req.queue,
                        visibility_ms: req.visibility_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::QLeaseJob(job_opt) =
                sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let resp = match job_opt {
                Some(job) => QLeaseJobResp {
                    job_id: Some(job.job_id),
                    fencing_token: job.fencing_token,
                    attempts: job.attempts.min(u32::from(u16::MAX)) as u16,
                    dedup_key: job.dedup_key,
                    payload: job.payload,
                    analyze_bytes: encode_analyze(sr.analyze),
                },
                None => QLeaseJobResp {
                    job_id: None,
                    fencing_token: 0,
                    attempts: 0,
                    dedup_key: None,
                    payload: Vec::new(),
                    analyze_bytes: encode_analyze(sr.analyze),
                },
            };
            let payload = resp.encode().map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::QAck => {
            let req = QAckReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_queue_route(state, req_ns, &req.queue, true, hdr.flags)
                .map_err(|e| (e, 0, req.queue.as_bytes().to_vec()))?;
            let owner = route_queue_core(req_ns, req.queue.as_bytes(), n_shards);
            let preview = req.queue.as_bytes().to_vec();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::QAck {
                        ns_id: req_ns,
                        queue: req.queue,
                        job_id: req.job_id,
                        fencing_token: req.fencing_token,
                        result: req.result,
                        result_ttl_ms: req.result_ttl_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::QAck(out) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let mut flags = resp_flags_base;
            if out.cache_skipped_pressure {
                flags |= FLAG_CACHE_SKIPPED_PRESSURE;
            }
            let payload = QAckResp {
                ok: out.acked,
                cache_skipped_pressure: out.cache_skipped_pressure,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, flags, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::QNack => {
            let req = QNackReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_queue_route(state, req_ns, &req.queue, true, hdr.flags)
                .map_err(|e| (e, 0, req.queue.as_bytes().to_vec()))?;
            let owner = route_queue_core(req_ns, req.queue.as_bytes(), n_shards);
            let preview = req.queue.as_bytes().to_vec();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::QNack {
                        ns_id: req_ns,
                        queue: req.queue,
                        job_id: req.job_id,
                        fencing_token: req.fencing_token,
                        delay_ms: req.requeue_delay_ms,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::Bool(ok) = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::QDlqPeek => {
            let req = QDlqPeekReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_queue_route(state, req_ns, &req.queue, false, hdr.flags)
                .map_err(|e| (e, 0, req.queue.as_bytes().to_vec()))?;
            let owner = route_queue_core(req_ns, req.queue.as_bytes(), n_shards);
            let preview = req.queue.as_bytes().to_vec();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::QDlqPeek {
                        ns_id: req_ns,
                        queue: req.queue,
                        limit: req.limit as usize,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::QDlqPeek(entries) =
                sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let items = entries
                .into_iter()
                .map(|e| QDlqItem {
                    job_id: e.job_id,
                    attempts: e.attempts.min(u32::from(u16::MAX)) as u16,
                    payload: e.payload,
                })
                .collect();
            let payload = QDlqPeekResp { items }
                .encode()
                .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::QDlqRequeue => {
            let req = QDlqRequeueReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_queue_route(state, req_ns, &req.queue, true, hdr.flags)
                .map_err(|e| (e, 0, req.queue.as_bytes().to_vec()))?;
            let owner = route_queue_core(req_ns, req.queue.as_bytes(), n_shards);
            let preview = req.queue.as_bytes().to_vec();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::QDlqRequeue {
                        ns_id: req_ns,
                        queue: req.queue,
                        count: 1,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::QDlqRequeue(n) =
                sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            replicate_if_durable(state, req_ns, owner).map_err(|e| (e, owner, preview.clone()))?;
            let payload = BoolResp {
                ok: n > 0,
                analyze_bytes: encode_analyze(sr.analyze),
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::QStats => {
            let req = QStatsReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            check_queue_route(state, req_ns, &req.queue, false, hdr.flags)
                .map_err(|e| (e, 0, req.queue.as_bytes().to_vec()))?;
            let owner = route_queue_core(req_ns, req.queue.as_bytes(), n_shards);
            let preview = req.queue.as_bytes().to_vec();
            let sr = state.shards[owner]
                .call(
                    ShardCommand::QStats {
                        ns_id: req_ns,
                        queue: req.queue,
                    },
                    probe_kind,
                )
                .map_err(|e| (e, owner, preview.clone()))?;
            let ShardResponse::QStats {
                stats,
                queue_ram_used,
                queue_ram_limit,
            } = sr.result.map_err(|e| (e, owner, preview.clone()))?
            else {
                return Err((unexpected_resp(), owner, preview));
            };
            let payload = QStatsResp {
                ready_high: stats.ready_high as u64,
                ready_normal: stats.ready_normal as u64,
                ready_low: stats.ready_low as u64,
                delayed: stats.delayed as u64,
                inflight: stats.inflight as u64,
                dlq: stats.dlq as u64,
                queue_ram_used,
                queue_ram_limit,
            }
            .encode()
            .map_err(|e| (e, owner, preview.clone()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: owner,
                key_preview: preview,
                is_error: false,
            })
        }
        MtrOp::ClusterStatus => {
            let resp = if let Some(cluster) = state.cluster.get() {
                cluster.cluster_status().map_err(|e| (e, 0, Vec::new()))?
            } else {
                let nid = u32::from(state.config.node_id);
                ClusterStatusResp {
                    cluster_enabled: false,
                    node_id: nid,
                    raft_role: String::from("Standalone"),
                    raft_term: 0,
                    leader_id: Some(nid),
                    topology_epoch: 0,
                    nodes: vec![ClusterNodeStatus {
                        node_id: nid,
                        client_addr: state.config.listen_addr.clone(),
                        peer_addr: state.config.cluster.peer_addr.clone(),
                        core_count: state.hw.core_count as u16,
                        alive: true,
                    }],
                    durable_groups: Vec::new(),
                }
            };
            let payload = resp.encode().map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::ClusterSlots => {
            let resp = if let Some(cluster) = state.cluster.get() {
                cluster.cluster_slots().map_err(|e| (e, 0, Vec::new()))?
            } else {
                let nid = u32::from(state.config.node_id);
                ClusterSlotsResp {
                    topology_epoch: 0,
                    slot_owners: vec![nid; CLUSTER_SLOTS],
                    nodes: vec![ClusterNodeEndpoint {
                        node_id: nid,
                        client_addr: state.config.listen_addr.clone(),
                        alive: true,
                    }],
                }
            };
            let payload = resp.encode().map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::ClusterJoin => {
            ensure_system_ns(auth).map_err(|e| (e, 0, Vec::new()))?;
            let req = ClusterJoinReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            let Some(cluster) = state.cluster.get() else {
                return Err((
                    MetatronError::InvalidArgument("cluster mode is disabled".into()),
                    0,
                    Vec::new(),
                ));
            };
            cluster
                .propose_and_wait(
                    state,
                    MetaCommand::RegisterNode {
                        node_id: req.node_id,
                        client_addr: req.client_addr,
                        peer_addr: req.peer_addr,
                        core_count: req.core_count,
                        now_ms: epoch_millis(),
                    },
                )
                .map_err(|e| (e, 0, Vec::new()))?;
            let payload = BoolResp {
                ok: true,
                analyze_bytes: None,
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::ClusterLeave => {
            ensure_system_ns(auth).map_err(|e| (e, 0, Vec::new()))?;
            let req = ClusterLeaveReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            let Some(cluster) = state.cluster.get() else {
                return Err((
                    MetatronError::InvalidArgument("cluster mode is disabled".into()),
                    0,
                    Vec::new(),
                ));
            };
            cluster
                .propose_and_wait(
                    state,
                    MetaCommand::RemoveNode {
                        node_id: req.node_id,
                    },
                )
                .map_err(|e| (e, 0, Vec::new()))?;
            let payload = BoolResp {
                ok: true,
                analyze_bytes: None,
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::ClusterPromote => {
            ensure_system_ns(auth).map_err(|e| (e, 0, Vec::new()))?;
            let req = ClusterPromoteReq::decode(&frame.payload).map_err(|e| (e, 0, Vec::new()))?;
            let Some(cluster) = state.cluster.get() else {
                return Err((
                    MetatronError::InvalidArgument("cluster mode is disabled".into()),
                    0,
                    Vec::new(),
                ));
            };
            cluster
                .propose_and_wait(
                    state,
                    MetaCommand::PromoteDurablePrimary {
                        ns_id: req.ns_id.0,
                        new_primary: req.new_primary,
                        min_epoch: req.min_epoch,
                    },
                )
                .map_err(|e| (e, 0, Vec::new()))?;
            let payload = BoolResp {
                ok: true,
                analyze_bytes: None,
            }
            .encode()
            .map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::ReplStatus => {
            let resp = if let Some(cluster) = state.cluster.get() {
                cluster.repl_status().map_err(|e| (e, 0, Vec::new()))?
            } else {
                ReplStatusResp {
                    node_id: u32::from(state.config.node_id),
                    groups: Vec::new(),
                }
            };
            let payload = resp.encode().map_err(|e| (e, 0, Vec::new()))?;
            Ok(DispatchOutcome {
                frame: MtrFrame::new(MtrOp::Ok, resp_flags_base, req_id, hdr.ns_id, payload),
                owner_core: 0,
                key_preview: Vec::new(),
                is_error: false,
            })
        }
        MtrOp::ReplHello
        | MtrOp::ReplSnapshotChunk
        | MtrOp::ReplAppendBatch
        | MtrOp::ReplAck
        | MtrOp::ReplFence => Err((
            MetatronError::Protocol("replication frames use cluster peer transport".into()),
            0,
            Vec::new(),
        )),
        MtrOp::Auth | MtrOp::Ping | MtrOp::Pong | MtrOp::Ok | MtrOp::Err => Err((
            MetatronError::Protocol(format!("unexpected client opcode: {:?}", hdr.opcode)),
            0,
            Vec::new(),
        )),
    }
}

pub fn collect_ns_stats(state: &ServerState, ns_id: NsId) -> Result<NsStatsResp> {
    let spec = state
        .catalog
        .read()
        .map_err(|_| MetatronError::Internal("catalog lock poisoned".into()))?
        .get(ns_id)
        .cloned()
        .ok_or(MetatronError::NamespaceNotFound(ns_id.0))?;

    let mut used_bytes = 0u64;
    let mut key_count = 0u64;
    let mut queue_count = 0u32;

    for shard in &state.shards {
        let sr = shard.call(ShardCommand::NamespaceStats(ns_id), ProbeKind::None)?;
        if let ShardResponse::NsStats(st) = sr.result? {
            used_bytes = used_bytes
                .saturating_add(st.cache_used_bytes)
                .saturating_add(st.queue_used_bytes);
            key_count = key_count.saturating_add(st.key_count as u64);
            queue_count = queue_count.saturating_add(st.queue_count as u32);
        }
    }

    Ok(NsStatsResp {
        spec,
        used_bytes,
        key_count,
        queue_count,
        cache_admit: state.pressure.cache_admit(),
        sys_ram_pct: state.pressure.used_pct(),
    })
}

pub fn collect_ns_list(state: &ServerState) -> Result<NsListResp> {
    let specs = state
        .catalog
        .read()
        .map_err(|_| MetatronError::Internal("catalog lock poisoned".into()))?
        .list();
    let mut namespaces = Vec::with_capacity(specs.len());
    for spec in specs {
        namespaces.push(collect_ns_stats(state, spec.ns_id)?);
    }
    Ok(NsListResp { namespaces })
}

pub fn run_backup(state: &ServerState, req: &BackupRunReq) -> Result<BackupSummary> {
    let mut items_by_core = Vec::with_capacity(state.shards.len());
    for shard in &state.shards {
        let sr = shard.call(ShardCommand::ExportSnapshot(req.ns_id), ProbeKind::None)?;
        let ShardResponse::Snapshot(items) = sr.result? else {
            return Err(unexpected_resp());
        };
        items_by_core.push((shard.core_id() as u16, items));
    }

    let chunk_cfg = BackupChunkConfig {
        chunk_size_bytes: (state.config.backup.chunk_size_kb as usize).saturating_mul(1024),
        chunk_timeout_ms: state.config.backup.chunk_timeout_ms,
        zstd_level: DEFAULT_ZSTD_LEVEL,
    };

    let effective_target = if req.target.is_empty() {
        state.config.backup.default_target.as_str()
    } else {
        req.target.as_str()
    };

    if effective_target == "s3" || effective_target.starts_with("s3://") {
        let (s3_cfg, key) = resolve_s3_target(state, effective_target, &req.name)?;
        return backup_to_s3(&s3_cfg, &key, &items_by_core, &chunk_cfg);
    }

    let target_path = resolve_local_backup_path(state, effective_target, &req.name)?;
    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    write_local_backup(&target_path, &items_by_core, &chunk_cfg)
}

pub fn run_restore(state: &ServerState, req: &RestoreRunReq) -> Result<usize> {
    let items = if req.source.starts_with("s3://") {
        let (s3_cfg, key) = resolve_s3_target(state, &req.source, "")?;
        restore_from_s3(&s3_cfg, &key, req.ns_id)?
    } else {
        read_local_backup(Path::new(&req.source), req.ns_id)?
    };

    let n_shards = state.shards.len();
    let mut ns_specs: BTreeMap<NsId, NamespaceSpec> = BTreeMap::new();
    let mut per_core: Vec<Vec<SnapshotItem>> = (0..n_shards).map(|_| Vec::new()).collect();

    for item in items {
        match item {
            SnapshotItem::Namespace(spec) => {
                ns_specs.insert(spec.ns_id, spec);
            }
            SnapshotItem::Entry {
                ns_id,
                kind,
                pinned,
                expire_ms,
                key,
                val,
            } => {
                let owner = route_key_core(ns_id, &key, n_shards);
                per_core[owner].push(SnapshotItem::Entry {
                    ns_id,
                    kind,
                    pinned,
                    expire_ms,
                    key,
                    val,
                });
            }
            SnapshotItem::QueueJob {
                ns_id,
                queue,
                job_id,
                priority,
                state: job_state,
                attempts,
                max_retries,
                timestamp_ms,
                fencing_token,
                dedup_key,
                payload,
            } => {
                let owner = route_queue_core(ns_id, queue.as_bytes(), n_shards);
                per_core[owner].push(SnapshotItem::QueueJob {
                    ns_id,
                    queue,
                    job_id,
                    priority,
                    state: job_state,
                    attempts,
                    max_retries,
                    timestamp_ms,
                    fencing_token,
                    dedup_key,
                    payload,
                });
            }
        }
    }

    let ns_items: Vec<SnapshotItem> = ns_specs
        .values()
        .cloned()
        .map(SnapshotItem::Namespace)
        .collect();
    {
        let mut cat = state
            .catalog
            .write()
            .map_err(|_| MetatronError::Internal("catalog lock poisoned".into()))?;
        for spec in ns_specs.values() {
            cat.upsert(spec.clone())?;
        }
    }

    let mut total_restored = ns_specs.len();
    for (core_id, core_items) in per_core.into_iter().enumerate() {
        let mut batch = Vec::with_capacity(ns_items.len() + core_items.len());
        batch.extend(ns_items.iter().cloned());
        total_restored += core_items.len();
        batch.extend(core_items);
        let sr =
            state.shards[core_id].call(ShardCommand::ImportSnapshot(batch), ProbeKind::None)?;
        let _ = sr.result?;
    }

    Ok(total_restored)
}

fn resolve_local_backup_path(state: &ServerState, target: &str, name: &str) -> Result<PathBuf> {
    if target == "local" {
        let file = if name.is_empty() {
            String::from("backup.mtrb")
        } else if name.ends_with(".mtrb") {
            name.to_owned()
        } else {
            format!("{name}.mtrb")
        };
        return Ok(state.config.data_dir.join("backups").join(file));
    }
    let path = PathBuf::from(target);
    if target.ends_with('/') || path.is_dir() {
        let file = if name.is_empty() {
            String::from("backup.mtrb")
        } else if name.ends_with(".mtrb") {
            name.to_owned()
        } else {
            format!("{name}.mtrb")
        };
        return Ok(path.join(file));
    }
    Ok(path)
}

fn resolve_s3_target(state: &ServerState, target: &str, name: &str) -> Result<(S3Config, String)> {
    let bcfg = &state.config.backup;
    let access_key = state.sealer.unseal_if_sealed(&bcfg.s3_access_key)?;
    let secret_key = state.sealer.unseal_if_sealed(&bcfg.s3_secret_key)?;
    let mut bucket = bcfg.s3_bucket.clone();

    let key = if let Some(rest) = target.strip_prefix("s3://") {
        let (b, k) = rest.split_once('/').ok_or_else(|| {
            MetatronError::InvalidArgument(format!(
                "invalid s3 uri (expected s3://bucket/key): {target}"
            ))
        })?;
        if !b.is_empty() {
            bucket = b.to_owned();
        }
        if k.is_empty() {
            if name.is_empty() {
                return Err(MetatronError::InvalidArgument(
                    "missing s3 object key".into(),
                ));
            }
            name.to_owned()
        } else {
            k.to_owned()
        }
    } else if name.is_empty() {
        return Err(MetatronError::InvalidArgument(
            "backup name required for s3 target".into(),
        ));
    } else {
        name.to_owned()
    };

    let s3 = S3Config {
        endpoint: bcfg.s3_endpoint.clone(),
        bucket,
        region: bcfg.s3_region.clone(),
        access_key,
        secret_key,
    };
    s3.validate()?;
    Ok((s3, key))
}

fn check_key_route(
    state: &ServerState,
    ns_id: NsId,
    key: &[u8],
    is_write: bool,
    flags: u32,
) -> Result<()> {
    if let Some(cluster) = state.cluster.get() {
        let slot = route_key_slot(ns_id, key);
        cluster.check_data_routing(ns_id, slot, is_write, (flags & FLAG_READ_REPLICA) != 0)?;
    }
    Ok(())
}

fn check_queue_route(
    state: &ServerState,
    ns_id: NsId,
    queue: &str,
    is_write: bool,
    flags: u32,
) -> Result<()> {
    if let Some(cluster) = state.cluster.get() {
        let slot = route_queue_slot(ns_id, queue.as_bytes());
        cluster.check_data_routing(ns_id, slot, is_write, (flags & FLAG_READ_REPLICA) != 0)?;
    }
    Ok(())
}

fn replicate_if_durable(state: &ServerState, ns_id: NsId, owner_core: usize) -> Result<()> {
    if let Some(cluster) = state.cluster.get() {
        cluster.replicate_durable_write(state, ns_id, owner_core)?;
    }
    Ok(())
}

fn ensure_system_ns(auth: &AuthSession) -> Result<()> {
    if auth.ns_id != SYSTEM_NS_ID {
        return Err(MetatronError::PermissionDenied(
            "operation requires system namespace 0".into(),
        ));
    }
    Ok(())
}

fn rollback_ns_create(state: &ServerState, ns_id: NsId, registered_cores: &[usize]) {
    if let Ok(mut cat) = state.catalog.write() {
        let _ = cat.remove(ns_id);
    }
    for &cid in registered_cores {
        let _ = state.shards[cid].call(ShardCommand::DropNamespace(ns_id), ProbeKind::None);
    }
}

fn check_probe_perms(auth: &AuthSession, flags: u32) -> Result<ProbeKind> {
    if (flags & FLAG_PERF) != 0 {
        require_perm(auth, PermMask::PERF)?;
        if (flags & FLAG_ANALYZE) != 0 {
            require_perm(auth, PermMask::ANALYZE)?;
        }
        return Ok(ProbeKind::Perf);
    }
    if (flags & FLAG_ANALYZE) != 0 {
        require_perm(auth, PermMask::ANALYZE)?;
        return Ok(ProbeKind::Shallow);
    }
    Ok(ProbeKind::None)
}

fn required_perm_for_op(op: MtrOp) -> Result<PermMask> {
    match op {
        MtrOp::NsCreate
        | MtrOp::NsDrop
        | MtrOp::NsList
        | MtrOp::UserGrant
        | MtrOp::UserRevoke
        | MtrOp::SlowLog
        | MtrOp::ClusterJoin
        | MtrOp::ClusterLeave
        | MtrOp::ClusterPromote
        | MtrOp::ReplHello
        | MtrOp::ReplSnapshotChunk
        | MtrOp::ReplAppendBatch
        | MtrOp::ReplAck
        | MtrOp::ReplFence => Ok(PermMask::ADMIN),
        MtrOp::BackupRun | MtrOp::RestoreRun => Ok(PermMask::BACKUP),
        MtrOp::NsStats
        | MtrOp::ClusterStatus
        | MtrOp::ClusterSlots
        | MtrOp::ReplStatus
        | MtrOp::Get
        | MtrOp::MGet
        | MtrOp::Ttl
        | MtrOp::HGet
        | MtrOp::ZRange
        | MtrOp::BitGet
        | MtrOp::BitCount
        | MtrOp::BitPos => Ok(PermMask::READ),
        MtrOp::BitOp => Ok(PermMask::READ.union(PermMask::WRITE)),
        MtrOp::Set
        | MtrOp::MSet
        | MtrOp::Del
        | MtrOp::Cas
        | MtrOp::Incr
        | MtrOp::Touch
        | MtrOp::RateLimit
        | MtrOp::LeaseAcquire
        | MtrOp::LeaseRenew
        | MtrOp::LeaseRelease
        | MtrOp::HSet
        | MtrOp::HDel
        | MtrOp::ZAdd
        | MtrOp::ZRem
        | MtrOp::BitSet
        | MtrOp::BitMask => Ok(PermMask::WRITE),
        MtrOp::QEnqueue
        | MtrOp::QLeaseJob
        | MtrOp::QAck
        | MtrOp::QNack
        | MtrOp::QDlqPeek
        | MtrOp::QDlqRequeue
        | MtrOp::QStats => Ok(PermMask::QUEUE),
        MtrOp::Auth | MtrOp::Ping | MtrOp::Pong | MtrOp::Ok | MtrOp::Err => Err(
            MetatronError::Protocol(format!("unexpected opcode in dispatch: {op:?}")),
        ),
    }
}

fn encode_analyze(report: Option<AnalyzeReport>) -> Option<Vec<u8>> {
    report.map(|r| r.encode().to_vec())
}

fn merge_analyze(acc: &mut Option<AnalyzeReport>, next: Option<AnalyzeReport>, cross_core: bool) {
    let Some(r) = next else {
        return;
    };
    match acc {
        None => {
            let mut first = r;
            if cross_core {
                first.cross_core_hop = true;
            }
            *acc = Some(first);
        }
        Some(a) => {
            a.cross_core_hop |= cross_core || r.cross_core_hop;
            a.simd_probe_steps = a.simd_probe_steps.saturating_add(r.simd_probe_steps);
            a.slab_alloc_bytes = a.slab_alloc_bytes.saturating_add(r.slab_alloc_bytes);
            a.cache_admit |= r.cache_admit;
            a.dedup_hit |= r.dedup_hit;
            a.wal_commit_us = a.wal_commit_us.saturating_add(r.wal_commit_us);
            a.total_us = a.total_us.saturating_add(r.total_us);
            a.pmu_cycles = a.pmu_cycles.saturating_add(r.pmu_cycles);
            a.pmu_instructions = a.pmu_instructions.saturating_add(r.pmu_instructions);
            a.pmu_cache_misses = a.pmu_cache_misses.saturating_add(r.pmu_cache_misses);
            a.pmu_branch_misses = a.pmu_branch_misses.saturating_add(r.pmu_branch_misses);
            if a.pmu_mode == PmuMode::Disabled && r.pmu_mode != PmuMode::Disabled {
                a.pmu_mode = r.pmu_mode;
            }
        }
    }
}

fn chunk_response_frames(frame: MtrFrame) -> Vec<MtrFrame> {
    if frame.payload.len() <= MTR1_MAX_FRAME_LEN {
        return vec![frame];
    }
    let total_chunks = frame.payload.len().div_ceil(MTR1_MAX_FRAME_LEN);
    let mut out = Vec::with_capacity(total_chunks);
    let base_flags = frame.header.flags & !(FLAG_CHUNK_MORE | FLAG_CHUNK_END);
    for (idx, part) in frame.payload.chunks(MTR1_MAX_FRAME_LEN).enumerate() {
        let cflag = if idx + 1 == total_chunks {
            FLAG_CHUNK_END
        } else {
            FLAG_CHUNK_MORE
        };
        out.push(MtrFrame {
            header: MtrHeader {
                magic: MTR1_MAGIC,
                version: MTR1_VERSION,
                opcode: frame.header.opcode,
                flags: base_flags | cflag,
                req_id: frame.header.req_id,
                ns_id: frame.header.ns_id,
                payload_len: part.len() as u32,
                crc32c: 0,
                chunk_seq: idx as u32,
            },
            payload: part.to_vec(),
        });
    }
    out
}

fn unexpected_resp() -> MetatronError {
    MetatronError::Internal("unexpected shard response variant".into())
}
