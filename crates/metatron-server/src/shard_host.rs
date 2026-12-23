use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use metatron_config::{LogFormat as CfgLogFormat, LogLevel as CfgLogLevel, MetatronConfig};
use metatron_core::{
    BitOpKind, HardwareProfile, JobId, JobPriority, MetatronError, NamespaceSpec, NsId, Result,
    configure_frontline_thread, configure_logistics_thread,
};
use metatron_engine::{
    BitMaskOutcome, BitMaskParams, CoreShard, LeaseOutcome, NsRuntimeStats, QAckOutcome, QAckReq,
    QDlqEntry, QEnqueueOutcome, QEnqueueReq, QLeasedJob, QStats, RateLimitOutcome, SnapshotItem,
    WriteOpts,
};
use metatron_mem::MemoryPressureMonitor;
use metatron_observability::{
    ActiveOpProbe, AnalyzeReport, CoreMetricsShard, LogFormat, LogLevel, LogProducer,
    MetricsRegistry, NoopProbe, OpProbe, log_channel,
};
use metatron_wal::{WalRecord, WalWriter, replay_dir};
use metatron_wire::SetReq;

use crate::cluster::ClusterCoordinator;

const WAL_STAGING_BYTES: usize = 256 * 1024;
const WAL_GROUP_COMMIT_MAX_OPS: usize = 64;
const WAL_GROUP_COMMIT_FLUSH_BYTES: usize = (WAL_STAGING_BYTES * 3) / 4;
const WAL_SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const TICK_INTERVAL: Duration = Duration::from_millis(1);
const LOGISTICS_POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    None,
    Shallow,
    Perf,
}

pub enum ShardCommand {
    Get {
        ns_id: NsId,
        key: Vec<u8>,
    },
    Set {
        ns_id: NsId,
        key: Vec<u8>,
        value: Vec<u8>,
        ttl_ms: u64,
        pinned: bool,
    },
    MGetBatch {
        ns_id: NsId,
        keys: Vec<Vec<u8>>,
    },
    MSetBatch {
        ns_id: NsId,
        items: Vec<SetReq>,
    },
    Del {
        ns_id: NsId,
        key: Vec<u8>,
    },
    Cas {
        ns_id: NsId,
        key: Vec<u8>,
        expected: Option<Vec<u8>>,
        new_value: Vec<u8>,
        ttl_ms: u64,
    },
    Incr {
        ns_id: NsId,
        key: Vec<u8>,
        delta: i64,
        ttl_ms: u64,
    },
    Ttl {
        ns_id: NsId,
        key: Vec<u8>,
    },
    Touch {
        ns_id: NsId,
        key: Vec<u8>,
        ttl_ms: u64,
    },
    RateLimit {
        ns_id: NsId,
        key: Vec<u8>,
        limit: u64,
        window_ms: u64,
        cost: u64,
    },
    LeaseAcquire {
        ns_id: NsId,
        key: Vec<u8>,
        owner: Vec<u8>,
        ttl_ms: u64,
    },
    LeaseRenew {
        ns_id: NsId,
        key: Vec<u8>,
        owner: Vec<u8>,
        fencing_token: u64,
        ttl_ms: u64,
    },
    LeaseRelease {
        ns_id: NsId,
        key: Vec<u8>,
        owner: Vec<u8>,
        fencing_token: u64,
    },
    HGet {
        ns_id: NsId,
        key: Vec<u8>,
        field: Vec<u8>,
    },
    HSet {
        ns_id: NsId,
        key: Vec<u8>,
        field: Vec<u8>,
        value: Vec<u8>,
        ttl_ms: u64,
    },
    HDel {
        ns_id: NsId,
        key: Vec<u8>,
        field: Vec<u8>,
    },
    ZAdd {
        ns_id: NsId,
        key: Vec<u8>,
        score: f64,
        member: Vec<u8>,
        ttl_ms: u64,
    },
    ZRange {
        ns_id: NsId,
        key: Vec<u8>,
        start: i64,
        stop: i64,
    },
    ZRem {
        ns_id: NsId,
        key: Vec<u8>,
        member: Vec<u8>,
    },
    BitSet {
        ns_id: NsId,
        key: Vec<u8>,
        bit_offset: u64,
        value: bool,
        ttl_ms: u64,
        pinned: bool,
    },
    BitGet {
        ns_id: NsId,
        key: Vec<u8>,
        bit_offset: u64,
    },
    BitCount {
        ns_id: NsId,
        key: Vec<u8>,
        start_byte: i64,
        end_byte: i64,
    },
    BitPos {
        ns_id: NsId,
        key: Vec<u8>,
        bit: bool,
        start_byte: i64,
        end_byte: i64,
    },
    BitMask {
        ns_id: NsId,
        key: Vec<u8>,
        byte_offset: u32,
        op: BitOpKind,
        mask: Vec<u8>,
        ttl_ms: u64,
        pinned: bool,
    },
    BitRawGetBatch {
        ns_id: NsId,
        keys: Vec<Vec<u8>>,
    },
    BitStoreRaw {
        ns_id: NsId,
        key: Vec<u8>,
        bytes: Vec<u8>,
        ttl_ms: u64,
        pinned: bool,
    },
    QEnqueue {
        ns_id: NsId,
        queue: String,
        dedup_key: Option<Vec<u8>>,
        priority: JobPriority,
        delay_ms: u64,
        max_retries: u32,
        payload: Vec<u8>,
    },
    QLeaseJob {
        ns_id: NsId,
        queue: String,
        visibility_ms: u64,
    },
    QAck {
        ns_id: NsId,
        queue: String,
        job_id: JobId,
        fencing_token: u64,
        result: Option<Vec<u8>>,
        result_ttl_ms: u64,
    },
    QNack {
        ns_id: NsId,
        queue: String,
        job_id: JobId,
        fencing_token: u64,
        delay_ms: u64,
    },
    QDlqPeek {
        ns_id: NsId,
        queue: String,
        limit: usize,
    },
    QDlqRequeue {
        ns_id: NsId,
        queue: String,
        count: usize,
    },
    QStats {
        ns_id: NsId,
        queue: String,
    },
    RegisterNamespace(NamespaceSpec),
    DropNamespace(NsId),
    NamespaceStats(NsId),
    ExportSnapshot(Option<NsId>),
    ImportSnapshot(Vec<SnapshotItem>),
    SetFencingEpoch(u64),
    SetWalCapture(bool),
    DrainCapturedWal,
    ReplayWal(Vec<WalRecord>),
    WalFlush,
    Shutdown,
}

pub enum ShardResponse {
    Ok,
    Bool(bool),
    Value(Option<Vec<u8>>),
    Values(Vec<Option<Vec<u8>>>),
    Incr(i64),
    Ttl(Option<u64>),
    RateLimit(RateLimitOutcome),
    Lease(LeaseOutcome),
    ZRange(Vec<(Vec<u8>, f64)>),
    BitCount(u64),
    BitPos(Option<u64>),
    BitMask(BitMaskOutcome),
    BitRawBatch(Vec<Vec<u8>>),
    BitStore {
        byte_len: u64,
        popcount: u64,
    },
    QEnqueue(QEnqueueOutcome),
    QLeaseJob(Option<QLeasedJob>),
    QAck(QAckOutcome),
    QDlqPeek(Vec<QDlqEntry>),
    QDlqRequeue(usize),
    QStats {
        stats: QStats,
        queue_ram_used: u64,
        queue_ram_limit: u64,
    },
    NsStats(NsRuntimeStats),
    Snapshot(Vec<SnapshotItem>),
    CapturedWal(Vec<WalRecord>),
    WalLsn(u64),
}

pub struct ShardResult {
    pub result: Result<ShardResponse>,
    pub analyze: Option<AnalyzeReport>,
}

struct ShardEnvelope {
    cmd: ShardCommand,
    probe: ProbeKind,
    wal_partition: u16,
    reply: SyncSender<ShardResult>,
}

pub struct ShardHandle {
    core_id: usize,
    tx: Sender<ShardEnvelope>,
}

impl ShardHandle {
    #[inline]
    pub fn core_id(&self) -> usize {
        self.core_id
    }

    pub fn submit(
        &self,
        cmd: ShardCommand,
        probe: ProbeKind,
    ) -> Result<mpsc::Receiver<ShardResult>> {
        self.submit_part(cmd, probe, 0)
    }

    pub fn submit_part(
        &self,
        cmd: ShardCommand,
        probe: ProbeKind,
        wal_partition: u16,
    ) -> Result<mpsc::Receiver<ShardResult>> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(ShardEnvelope {
                cmd,
                probe,
                wal_partition,
                reply: reply_tx,
            })
            .map_err(|_| MetatronError::Busy(format!("shard {} unavailable", self.core_id)))?;
        Ok(reply_rx)
    }

    pub fn call(&self, cmd: ShardCommand, probe: ProbeKind) -> Result<ShardResult> {
        self.call_part(cmd, probe, 0)
    }

    pub fn call_part(
        &self,
        cmd: ShardCommand,
        probe: ProbeKind,
        wal_partition: u16,
    ) -> Result<ShardResult> {
        let rx = self.submit_part(cmd, probe, wal_partition)?;
        rx.recv().map_err(|_| {
            MetatronError::Busy(format!("shard {} closed reply channel", self.core_id))
        })
    }
}

pub struct ShardHostHandles {
    pub shards: Vec<ShardHandle>,
    pub frontline_joins: Vec<JoinHandle<()>>,
    pub logistics_joins: Vec<JoinHandle<()>>,
}

#[derive(Default)]
struct MetricsSyncCursor {
    kv_ops_total: u64,
    queue_ops_total: u64,
    dedup_cache_hits: u64,
    quota_exceeded_total: u64,
    cache_pressure_skips: u64,
    madvise_reclaimed_pages: u64,
    uring_commits: u64,
}

impl MetricsSyncCursor {
    fn sync(&mut self, src: &CoreMetricsShard, dst: &CoreMetricsShard) {
        sync_counter(&mut self.kv_ops_total, &src.kv_ops_total, &dst.kv_ops_total);
        sync_counter(
            &mut self.queue_ops_total,
            &src.queue_ops_total,
            &dst.queue_ops_total,
        );
        sync_counter(
            &mut self.dedup_cache_hits,
            &src.dedup_cache_hits,
            &dst.dedup_cache_hits,
        );
        sync_counter(
            &mut self.quota_exceeded_total,
            &src.quota_exceeded_total,
            &dst.quota_exceeded_total,
        );
        sync_counter(
            &mut self.cache_pressure_skips,
            &src.cache_pressure_skips,
            &dst.cache_pressure_skips,
        );
        sync_counter(
            &mut self.madvise_reclaimed_pages,
            &src.madvise_reclaimed_pages,
            &dst.madvise_reclaimed_pages,
        );
        sync_counter(
            &mut self.uring_commits,
            &src.uring_commits,
            &dst.uring_commits,
        );
    }
}

#[inline]
fn sync_counter(
    prev: &mut u64,
    src: &std::sync::atomic::AtomicU64,
    dst: &std::sync::atomic::AtomicU64,
) {
    let cur = src.load(Ordering::Relaxed);
    let delta = cur.saturating_sub(*prev);
    if delta > 0 {
        dst.fetch_add(delta, Ordering::Relaxed);
        *prev = cur;
    }
}

pub fn spawn_shards(
    config: &MetatronConfig,
    hw: HardwareProfile,
    initial_namespaces: &[NamespaceSpec],
    pressure: Arc<MemoryPressureMonitor>,
    metrics: Arc<MetricsRegistry>,
    cluster_slot: Arc<OnceLock<Arc<ClusterCoordinator>>>,
    stop_flag: Arc<AtomicBool>,
) -> Result<ShardHostHandles> {
    let core_count = hw.core_count.max(1);
    let total_os_ram = pressure.total_bytes();
    let default_ns_ram = config.memory.default_ns_ram_mb.saturating_mul(1024 * 1024);
    let per_core_ram = if total_os_ram > 0 {
        (total_os_ram / core_count as u64)
            .max(default_ns_ram)
            .max(256 * 1024 * 1024)
    } else {
        default_ns_ram.max(256 * 1024 * 1024)
    };

    let wal_root = config.data_dir.join("wal");
    let log_format = map_log_format(config.observability.log_format);
    let min_log_level = map_log_level(config.observability.log_level);
    let probe_interval = Duration::from_millis(config.memory.probe_interval_ms.max(1));

    let mut shards = Vec::with_capacity(core_count);
    let mut frontline_joins = Vec::with_capacity(core_count);
    let mut logistics_joins = Vec::with_capacity(core_count);

    for core_id in 0..core_count {
        let (tx, rx) = mpsc::channel::<ShardEnvelope>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<()>>(1);
        let (log_prod, log_cons) = log_channel();

        let seed_ns = initial_namespaces.to_vec();
        let wal_dir = wal_root.clone();
        let shard_pressure = Arc::clone(&pressure);
        let shard_registry = Arc::clone(&metrics);
        let io_path = hw.io_path;

        let init = FrontlineInit {
            core_id,
            per_core_ram,
            wal_dir,
            io_path,
            seed_ns,
            pressure: shard_pressure,
            registry: shard_registry,
            cluster_slot: Arc::clone(&cluster_slot),
            logger: log_prod,
            min_log_level,
            rx,
            ready_tx,
        };

        let frontline = thread::Builder::new()
            .name(format!("metatron-frontline-{core_id}"))
            .spawn(move || {
                configure_frontline_thread(core_id);
                run_frontline_loop(init);
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                stop_flag.store(true, Ordering::Release);
                let _ = frontline.join();
                return Err(e);
            }
            Err(_) => {
                stop_flag.store(true, Ordering::Release);
                let _ = frontline.join();
                return Err(MetatronError::Internal(format!(
                    "frontline thread {core_id} exited during boot"
                )));
            }
        }

        let log_stop = Arc::clone(&stop_flag);
        let log_pressure = if core_id == 0 {
            Some(Arc::clone(&pressure))
        } else {
            None
        };
        let logistics = thread::Builder::new()
            .name(format!("metatron-logistics-{core_id}"))
            .spawn(move || {
                configure_logistics_thread(core_id);
                let mut last_probe = Instant::now();
                while !log_stop.load(Ordering::Acquire) {
                    let _ = log_cons.drain_to_stdio(log_format);
                    if let Some(ref mon) = log_pressure
                        && last_probe.elapsed() >= probe_interval
                    {
                        let _ = mon.sample_os();
                        last_probe = Instant::now();
                    }
                    thread::sleep(LOGISTICS_POLL_INTERVAL);
                }
                let _ = log_cons.drain_to_stdio(log_format);
            })?;

        shards.push(ShardHandle { core_id, tx });
        frontline_joins.push(frontline);
        logistics_joins.push(logistics);
    }

    Ok(ShardHostHandles {
        shards,
        frontline_joins,
        logistics_joins,
    })
}

struct FrontlineInit {
    core_id: usize,
    per_core_ram: u64,
    wal_dir: PathBuf,
    io_path: metatron_core::IoPath,
    seed_ns: Vec<NamespaceSpec>,
    pressure: Arc<MemoryPressureMonitor>,
    registry: Arc<MetricsRegistry>,
    cluster_slot: Arc<OnceLock<Arc<ClusterCoordinator>>>,
    logger: LogProducer,
    min_log_level: LogLevel,
    rx: mpsc::Receiver<ShardEnvelope>,
    ready_tx: SyncSender<Result<()>>,
}

fn run_frontline_loop(init: FrontlineInit) {
    let FrontlineInit {
        core_id,
        per_core_ram,
        wal_dir,
        io_path,
        seed_ns,
        pressure,
        registry,
        cluster_slot,
        logger,
        min_log_level,
        rx,
        ready_tx,
    } = init;
    let wal = match WalWriter::open(
        &wal_dir,
        core_id,
        io_path,
        WAL_STAGING_BYTES,
        WAL_SEGMENT_MAX_BYTES,
    ) {
        Ok(w) => w,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };

    let replayed = match replay_dir(wal.core_dir()) {
        Ok((_, recs)) => recs,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };

    let shard_metrics = Arc::new(CoreMetricsShard::new());
    let mut shard = CoreShard::new(
        core_id,
        per_core_ram,
        Some(wal),
        pressure,
        Arc::clone(&shard_metrics),
    );

    let seed_items: Vec<SnapshotItem> = seed_ns.into_iter().map(SnapshotItem::Namespace).collect();
    if let Err(e) = shard.import_snapshot(&seed_items) {
        let _ = ready_tx.send(Err(e));
        return;
    }

    if !replayed.is_empty()
        && let Err(e) = shard.replay_wal(&replayed)
    {
        let _ = ready_tx.send(Err(e));
        return;
    }

    let mut sync_cursor = MetricsSyncCursor::default();
    sync_cursor.sync(&shard_metrics, registry.shard(core_id));

    if LogLevel::Info >= min_log_level {
        let _ = logger.try_log_fmt(
            LogLevel::Info,
            core_id as u16,
            format_args!(
                "shard online replayed_wal_records={} io_path={:?}",
                replayed.len(),
                io_path
            ),
        );
    }

    let _ = ready_tx.send(Ok(()));

    shard.set_wal_defer_commit(true);
    let mut next_tick = Instant::now() + TICK_INTERVAL;
    let mut pending_replies: Vec<(SyncSender<ShardResult>, ShardResult)> =
        Vec::with_capacity(WAL_GROUP_COMMIT_MAX_OPS);

    loop {
        let wait = next_tick.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait) {
            Ok(env) => {
                let mut stop = execute_or_stage_envelope(
                    core_id,
                    &mut shard,
                    env,
                    &mut pending_replies,
                    &shard_metrics,
                    &registry,
                    &mut sync_cursor,
                );
                if !stop {
                    while pending_replies.len() < WAL_GROUP_COMMIT_MAX_OPS {
                        if shard.wal_staging_used() >= WAL_GROUP_COMMIT_FLUSH_BYTES {
                            break;
                        }
                        let Ok(next_env) = rx.try_recv() else {
                            break;
                        };
                        if execute_or_stage_envelope(
                            core_id,
                            &mut shard,
                            next_env,
                            &mut pending_replies,
                            &shard_metrics,
                            &registry,
                            &mut sync_cursor,
                        ) {
                            stop = true;
                            break;
                        }
                        if pending_replies.is_empty() && Instant::now() >= next_tick {
                            break;
                        }
                    }
                }

                if !pending_replies.is_empty()
                    || shard.wal_has_uncommitted()
                    || shard.has_captured_wal()
                {
                    flush_group_commit_batch(
                        core_id,
                        &mut shard,
                        &cluster_slot,
                        &mut pending_replies,
                        &shard_metrics,
                        &registry,
                        &mut sync_cursor,
                    );
                }

                if stop {
                    let _ = shard.wal_flush();
                    sync_cursor.sync(&shard_metrics, registry.shard(core_id));
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        let now = Instant::now();
        if now >= next_tick {
            let _ = shard.tick();
            sync_cursor.sync(&shard_metrics, registry.shard(core_id));
            next_tick = now + TICK_INTERVAL;
        }
    }

    let _ = shard.wal_flush();
    sync_cursor.sync(&shard_metrics, registry.shard(core_id));
}

fn execute_or_stage_envelope(
    core_id: usize,
    shard: &mut CoreShard,
    env: ShardEnvelope,
    pending_replies: &mut Vec<(SyncSender<ShardResult>, ShardResult)>,
    shard_metrics: &CoreMetricsShard,
    registry: &MetricsRegistry,
    sync_cursor: &mut MetricsSyncCursor,
) -> bool {
    if matches!(env.cmd, ShardCommand::Shutdown) {
        let res = shard.wal_flush().map(|_| ShardResponse::Ok);
        sync_cursor.sync(shard_metrics, registry.shard(core_id));
        let _ = env.reply.send(ShardResult {
            result: res,
            analyze: None,
        });
        return true;
    }

    shard.set_wal_partition(env.wal_partition);
    let out = match env.probe {
        ProbeKind::None => {
            let mut probe = NoopProbe;
            let result = execute_command(shard, env.cmd, &mut probe);
            ShardResult {
                result,
                analyze: probe.finish(),
            }
        }
        ProbeKind::Shallow => {
            let mut probe = ActiveOpProbe::shallow(core_id as u16);
            let result = execute_command(shard, env.cmd, &mut probe);
            ShardResult {
                result,
                analyze: probe.finish(),
            }
        }
        ProbeKind::Perf => {
            let mut probe = ActiveOpProbe::perf(core_id as u16);
            let result = execute_command(shard, env.cmd, &mut probe);
            ShardResult {
                result,
                analyze: probe.finish(),
            }
        }
    };

    if pending_replies.is_empty() && !shard.wal_has_uncommitted() && !shard.has_captured_wal() {
        sync_cursor.sync(shard_metrics, registry.shard(core_id));
        let _ = env.reply.send(out);
    } else {
        pending_replies.push((env.reply, out));
    }
    false
}

fn flush_group_commit_batch(
    core_id: usize,
    shard: &mut CoreShard,
    cluster_slot: &OnceLock<Arc<ClusterCoordinator>>,
    pending_replies: &mut Vec<(SyncSender<ShardResult>, ShardResult)>,
    shard_metrics: &CoreMetricsShard,
    registry: &MetricsRegistry,
    sync_cursor: &mut MetricsSyncCursor,
) {
    let captured = shard.drain_captured_wal_partitioned();
    let semisync_targets = if !captured.is_empty()
        && let Some(cluster) = cluster_slot.get()
    {
        cluster.dispatch_captured_wal_batch(core_id, captured)
    } else {
        Vec::new()
    };

    let flush_start = Instant::now();
    let flush_res = shard.wal_flush();
    let flush_us = flush_start.elapsed().as_micros() as u64;

    if flush_res.is_ok()
        && !semisync_targets.is_empty()
        && let Some(cluster) = cluster_slot.get()
    {
        cluster.wait_semisync_batch(&semisync_targets);
    }

    sync_cursor.sync(shard_metrics, registry.shard(core_id));

    match flush_res {
        Ok(_) => {
            for (tx, mut out) in pending_replies.drain(..) {
                if let Some(ref mut report) = out.analyze {
                    report.wal_commit_us = report.wal_commit_us.saturating_add(flush_us);
                }
                let _ = tx.send(out);
            }
        }
        Err(err) => {
            let msg = err.to_string();
            for (tx, mut out) in pending_replies.drain(..) {
                if out.result.is_ok() {
                    out.result = Err(MetatronError::Internal(format!(
                        "wal group commit failed: {msg}"
                    )));
                }
                let _ = tx.send(out);
            }
        }
    }
}

fn execute_command<P: OpProbe>(
    shard: &mut CoreShard,
    cmd: ShardCommand,
    probe: &mut P,
) -> Result<ShardResponse> {
    match cmd {
        ShardCommand::Get { ns_id, key } => {
            Ok(ShardResponse::Value(shard.get(ns_id, &key, probe)?))
        }
        ShardCommand::Set {
            ns_id,
            key,
            value,
            ttl_ms,
            pinned,
        } => {
            shard.set(ns_id, &key, &value, ttl_ms, pinned, probe)?;
            Ok(ShardResponse::Bool(true))
        }
        ShardCommand::MGetBatch { ns_id, keys } => {
            let mut values = Vec::with_capacity(keys.len());
            for key in &keys {
                values.push(shard.get(ns_id, key, probe)?);
            }
            Ok(ShardResponse::Values(values))
        }
        ShardCommand::MSetBatch { ns_id, items } => {
            for item in &items {
                shard.set(
                    ns_id,
                    &item.key,
                    &item.value,
                    item.ttl_ms,
                    item.pinned,
                    probe,
                )?;
            }
            Ok(ShardResponse::Bool(true))
        }
        ShardCommand::Del { ns_id, key } => Ok(ShardResponse::Bool(shard.del(ns_id, &key, probe)?)),
        ShardCommand::Cas {
            ns_id,
            key,
            expected,
            new_value,
            ttl_ms,
        } => {
            let swapped = shard.cas(
                ns_id,
                &key,
                expected.as_deref(),
                &new_value,
                WriteOpts {
                    ttl_ms,
                    pinned: false,
                },
                probe,
            )?;
            Ok(ShardResponse::Bool(swapped))
        }
        ShardCommand::Incr {
            ns_id,
            key,
            delta,
            ttl_ms,
        } => Ok(ShardResponse::Incr(
            shard.incr(ns_id, &key, delta, ttl_ms, false, probe)?,
        )),
        ShardCommand::Ttl { ns_id, key } => {
            Ok(ShardResponse::Ttl(shard.ttl_ms(ns_id, &key, probe)?))
        }
        ShardCommand::Touch { ns_id, key, ttl_ms } => Ok(ShardResponse::Bool(
            shard.touch(ns_id, &key, ttl_ms, probe)?,
        )),
        ShardCommand::RateLimit {
            ns_id,
            key,
            limit,
            window_ms,
            cost,
        } => Ok(ShardResponse::RateLimit(
            shard.rate_limit(ns_id, &key, limit, window_ms, cost, probe)?,
        )),
        ShardCommand::LeaseAcquire {
            ns_id,
            key,
            owner,
            ttl_ms,
        } => Ok(ShardResponse::Lease(
            shard.lease_acquire(ns_id, &key, &owner, ttl_ms, probe)?,
        )),
        ShardCommand::LeaseRenew {
            ns_id,
            key,
            owner,
            fencing_token,
            ttl_ms,
        } => {
            let ok = shard.lease_renew(ns_id, &key, &owner, fencing_token, ttl_ms, probe)?;
            Ok(ShardResponse::Lease(LeaseOutcome {
                acquired: ok,
                fencing_token: if ok { fencing_token } else { 0 },
            }))
        }
        ShardCommand::LeaseRelease {
            ns_id,
            key,
            owner,
            fencing_token,
        } => Ok(ShardResponse::Bool(shard.lease_release(
            ns_id,
            &key,
            &owner,
            fencing_token,
            probe,
        )?)),
        ShardCommand::HGet { ns_id, key, field } => Ok(ShardResponse::Value(
            shard.hget(ns_id, &key, &field, probe)?,
        )),
        ShardCommand::HSet {
            ns_id,
            key,
            field,
            value,
            ttl_ms,
        } => Ok(ShardResponse::Bool(shard.hset(
            ns_id,
            &key,
            &field,
            &value,
            WriteOpts {
                ttl_ms,
                pinned: false,
            },
            probe,
        )?)),
        ShardCommand::HDel { ns_id, key, field } => {
            Ok(ShardResponse::Bool(shard.hdel(ns_id, &key, &field, probe)?))
        }
        ShardCommand::ZAdd {
            ns_id,
            key,
            score,
            member,
            ttl_ms,
        } => Ok(ShardResponse::Bool(shard.zadd(
            ns_id,
            &key,
            score,
            &member,
            WriteOpts {
                ttl_ms,
                pinned: false,
            },
            probe,
        )?)),
        ShardCommand::ZRange {
            ns_id,
            key,
            start,
            stop,
        } => Ok(ShardResponse::ZRange(
            shard.zrange(ns_id, &key, start, stop, probe)?,
        )),
        ShardCommand::ZRem { ns_id, key, member } => Ok(ShardResponse::Bool(
            shard.zrem(ns_id, &key, &member, probe)?,
        )),
        ShardCommand::BitSet {
            ns_id,
            key,
            bit_offset,
            value,
            ttl_ms,
            pinned,
        } => Ok(ShardResponse::Bool(shard.bit_set(
            ns_id,
            &key,
            bit_offset,
            value,
            WriteOpts { ttl_ms, pinned },
            probe,
        )?)),
        ShardCommand::BitGet {
            ns_id,
            key,
            bit_offset,
        } => Ok(ShardResponse::Bool(
            shard.bit_get(ns_id, &key, bit_offset, probe)?,
        )),
        ShardCommand::BitCount {
            ns_id,
            key,
            start_byte,
            end_byte,
        } => Ok(ShardResponse::BitCount(
            shard.bit_count(ns_id, &key, start_byte, end_byte, probe)?,
        )),
        ShardCommand::BitPos {
            ns_id,
            key,
            bit,
            start_byte,
            end_byte,
        } => Ok(ShardResponse::BitPos(
            shard.bit_pos(ns_id, &key, bit, start_byte, end_byte, probe)?,
        )),
        ShardCommand::BitMask {
            ns_id,
            key,
            byte_offset,
            op,
            mask,
            ttl_ms,
            pinned,
        } => Ok(ShardResponse::BitMask(shard.bit_mask(
            ns_id,
            &key,
            BitMaskParams {
                byte_offset,
                op,
                mask: &mask,
                opts: WriteOpts { ttl_ms, pinned },
            },
            probe,
        )?)),
        ShardCommand::BitRawGetBatch { ns_id, keys } => {
            let mut out = Vec::with_capacity(keys.len());
            for key in &keys {
                out.push(shard.bit_raw_get(ns_id, key, probe)?);
            }
            Ok(ShardResponse::BitRawBatch(out))
        }
        ShardCommand::BitStoreRaw {
            ns_id,
            key,
            bytes,
            ttl_ms,
            pinned,
        } => {
            let (byte_len, popcount) =
                shard.bit_store_raw(ns_id, &key, &bytes, WriteOpts { ttl_ms, pinned }, probe)?;
            Ok(ShardResponse::BitStore { byte_len, popcount })
        }
        ShardCommand::QEnqueue {
            ns_id,
            queue,
            dedup_key,
            priority,
            delay_ms,
            max_retries,
            payload,
        } => {
            let outcome = shard.q_enqueue(
                QEnqueueReq {
                    ns_id,
                    queue: &queue,
                    dedup_key: dedup_key.as_deref(),
                    priority,
                    delay_ms,
                    max_retries,
                    payload: &payload,
                },
                probe,
            )?;
            Ok(ShardResponse::QEnqueue(outcome))
        }
        ShardCommand::QLeaseJob {
            ns_id,
            queue,
            visibility_ms,
        } => Ok(ShardResponse::QLeaseJob(shard.q_lease_job(
            ns_id,
            &queue,
            visibility_ms,
            probe,
        )?)),
        ShardCommand::QAck {
            ns_id,
            queue,
            job_id,
            fencing_token,
            result,
            result_ttl_ms,
        } => {
            let outcome = shard.q_ack(
                QAckReq {
                    ns_id,
                    queue: &queue,
                    job_id,
                    fencing_token,
                    result: result.as_deref(),
                    result_ttl_ms,
                },
                probe,
            )?;
            Ok(ShardResponse::QAck(outcome))
        }
        ShardCommand::QNack {
            ns_id,
            queue,
            job_id,
            fencing_token,
            delay_ms,
        } => Ok(ShardResponse::Bool(shard.q_nack(
            ns_id,
            &queue,
            job_id,
            fencing_token,
            delay_ms,
            probe,
        )?)),
        ShardCommand::QDlqPeek {
            ns_id,
            queue,
            limit,
        } => Ok(ShardResponse::QDlqPeek(
            shard.q_dlq_peek(ns_id, &queue, limit, probe)?,
        )),
        ShardCommand::QDlqRequeue {
            ns_id,
            queue,
            count,
        } => Ok(ShardResponse::QDlqRequeue(
            shard.q_dlq_requeue(ns_id, &queue, count, probe)?,
        )),
        ShardCommand::QStats { ns_id, queue } => {
            let stats = shard.q_stats(ns_id, &queue, probe)?;
            Ok(ShardResponse::QStats {
                stats,
                queue_ram_used: shard.queue_used_bytes(),
                queue_ram_limit: shard.queue_limit_bytes(),
            })
        }
        ShardCommand::RegisterNamespace(spec) => {
            shard.register_namespace(spec)?;
            Ok(ShardResponse::Ok)
        }
        ShardCommand::DropNamespace(ns_id) => {
            shard.drop_namespace(ns_id)?;
            Ok(ShardResponse::Ok)
        }
        ShardCommand::NamespaceStats(ns_id) => {
            Ok(ShardResponse::NsStats(shard.namespace_stats(ns_id)?))
        }
        ShardCommand::ExportSnapshot(ns_filter) => Ok(ShardResponse::Snapshot(
            shard.export_durable_snapshot(ns_filter),
        )),
        ShardCommand::ImportSnapshot(items) => {
            let _ = shard.import_snapshot(&items)?;
            Ok(ShardResponse::Ok)
        }
        ShardCommand::SetFencingEpoch(epoch) => {
            shard.set_fencing_epoch(epoch);
            Ok(ShardResponse::Ok)
        }
        ShardCommand::SetWalCapture(enabled) => {
            shard.set_wal_capture(enabled);
            Ok(ShardResponse::Ok)
        }
        ShardCommand::DrainCapturedWal => {
            Ok(ShardResponse::CapturedWal(shard.drain_captured_wal()))
        }
        ShardCommand::ReplayWal(records) => {
            shard.replay_wal(&records)?;
            Ok(ShardResponse::Ok)
        }
        ShardCommand::WalFlush => Ok(ShardResponse::WalLsn(shard.wal_flush()?)),
        ShardCommand::Shutdown => Ok(ShardResponse::Ok),
    }
}

fn map_log_format(fmt: CfgLogFormat) -> LogFormat {
    match fmt {
        CfgLogFormat::Json => LogFormat::Json,
        CfgLogFormat::Text => LogFormat::Text,
    }
}

fn map_log_level(level: CfgLogLevel) -> LogLevel {
    match level {
        CfgLogLevel::Error => LogLevel::Error,
        CfgLogLevel::Warn => LogLevel::Warn,
        CfgLogLevel::Info => LogLevel::Info,
        CfgLogLevel::Debug | CfgLogLevel::Trace => LogLevel::Debug,
    }
}
