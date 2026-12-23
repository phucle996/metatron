pub mod catalog;
pub mod cluster;
pub mod dispatch;
pub mod ingress;
pub mod shard_host;
pub mod uds;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use metatron_config::MetatronConfig;
use metatron_core::{HardwareProfile, Result, boot_probe, epoch_millis};
use metatron_identity::{IdentityStore, SecretSealer};
use metatron_mem::MemoryPressureMonitor;
use metatron_observability::{
    MetricsHttpHandle, MetricsRegistry, SlowQueryRing, spawn_metrics_http_server_if_enabled,
};

use crate::catalog::NsCatalog;
use crate::cluster::ClusterCoordinator;
use crate::dispatch::ServerState;
use crate::ingress::spawn_tcp_ingress;
use crate::shard_host::{ProbeKind, ShardCommand, spawn_shards};
use crate::uds::spawn_uds_listener;

pub struct MetatronServer {
    state: Arc<ServerState>,
    stop_flag: Arc<AtomicBool>,
    listen_addr: SocketAddr,
    uds_path: PathBuf,
    metrics_handle: Option<MetricsHttpHandle>,
    tcp_join: Option<JoinHandle<()>>,
    uds_join: Option<JoinHandle<()>>,
    cluster_joins: Vec<JoinHandle<()>>,
    frontline_joins: Vec<JoinHandle<()>>,
    logistics_joins: Vec<JoinHandle<()>>,
    stopped: bool,
}

impl MetatronServer {
    pub fn start(config: MetatronConfig) -> Result<Self> {
        let hw = boot_probe();
        Self::start_inner(config, hw)
    }

    pub fn start_for_test(config: MetatronConfig, core_count: usize) -> Result<Self> {
        let mut hw = boot_probe();
        hw.core_count = core_count.max(1);
        Self::start_inner(config, hw)
    }

    fn start_inner(config: MetatronConfig, hw: HardwareProfile) -> Result<Self> {
        config.validate()?;
        fs::create_dir_all(&config.data_dir)?;

        let sealer = SecretSealer::open_or_init(&config.data_dir)?;
        let root_pw = sealer.unseal_if_sealed(&config.root_password)?;
        let identity = IdentityStore::open_or_init(&config.data_dir, &root_pw)?;

        let default_ns_ram = config.memory.default_ns_ram_mb.saturating_mul(1024 * 1024);
        let catalog = NsCatalog::open_or_init(
            &config.data_dir,
            default_ns_ram,
            config.memory.default_ttl_ms,
        )?;
        let initial_namespaces = catalog.list();

        let pressure = Arc::new(MemoryPressureMonitor::new(
            config.memory.high_watermark_pct,
            config.memory.low_watermark_pct,
        ));
        let _ = pressure.sample_os();

        let metrics = Arc::new(MetricsRegistry::new(hw.core_count));
        let slowlog_threshold_us = config.observability.slow_query_ms.saturating_mul(1_000);
        let slowlog = Arc::new(RwLock::new(SlowQueryRing::new(slowlog_threshold_us)));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let cluster_slot = Arc::new(OnceLock::new());
        let shard_hosts = spawn_shards(
            &config,
            hw,
            &initial_namespaces,
            Arc::clone(&pressure),
            Arc::clone(&metrics),
            Arc::clone(&cluster_slot),
            Arc::clone(&stop_flag),
        )?;

        let state = Arc::new(ServerState {
            shards: shard_hosts.shards,
            identity: RwLock::new(identity),
            catalog: RwLock::new(catalog),
            pressure,
            metrics: Arc::clone(&metrics),
            slowlog,
            config: config.clone(),
            hw,
            sealer,
            cluster: cluster_slot,
            shutdown_flag: Arc::clone(&stop_flag),
            boot_ms: epoch_millis(),
            slowlog_threshold_us,
        });

        let metrics_handle = spawn_metrics_http_server_if_enabled(
            config.observability.metrics_enabled,
            &config.observability.metrics_addr,
            metrics,
            Arc::clone(&stop_flag),
        )?;

        let tcp_handle = spawn_tcp_ingress(Arc::clone(&state), Arc::clone(&stop_flag))?;
        let uds_handle = spawn_uds_listener(Arc::clone(&state), Arc::clone(&stop_flag))?;

        let (state, cluster_joins) = if config.cluster.enabled {
            let coord = Arc::new(ClusterCoordinator::bind_and_init(
                &config,
                tcp_handle.local_addr,
                hw.core_count as u16,
            )?);
            state.cluster_slot_init(Arc::clone(&coord));
            let joins = coord.spawn_threads(Arc::clone(&state), Arc::clone(&stop_flag))?;
            (state, joins)
        } else {
            (state, Vec::new())
        };

        Ok(Self {
            state,
            stop_flag,
            listen_addr: tcp_handle.local_addr,
            uds_path: uds_handle.path,
            metrics_handle,
            tcp_join: Some(tcp_handle.join),
            uds_join: Some(uds_handle.join),
            cluster_joins,
            frontline_joins: shard_hosts.frontline_joins,
            logistics_joins: shard_hosts.logistics_joins,
            stopped: false,
        })
    }

    #[inline]
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    #[inline]
    pub fn uds_path(&self) -> &Path {
        &self.uds_path
    }

    #[inline]
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_handle.as_ref().map(|h| h.local_addr)
    }

    #[inline]
    pub fn pressure(&self) -> &Arc<MemoryPressureMonitor> {
        &self.state.pressure
    }

    #[inline]
    pub fn metrics(&self) -> &Arc<MetricsRegistry> {
        &self.state.metrics
    }

    #[inline]
    pub fn hw(&self) -> HardwareProfile {
        self.state.hw
    }

    #[inline]
    pub fn state(&self) -> &Arc<ServerState> {
        &self.state
    }

    #[inline]
    pub fn is_stopping(&self) -> bool {
        self.stop_flag.load(Ordering::Acquire)
    }

    pub fn request_shutdown(&self) {
        self.stop_flag.store(true, Ordering::Release);
    }

    pub fn wait_until_stopped(&self, external_stop: &AtomicBool) {
        while !self.stop_flag.load(Ordering::Acquire) && !external_stop.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.stop_flag.store(true, Ordering::Release);

        if let Some(j) = self.tcp_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.uds_join.take() {
            let _ = j.join();
        }
        for j in self.cluster_joins.drain(..) {
            let _ = j.join();
        }
        if let Some(m) = self.metrics_handle.take() {
            m.join();
        }

        for shard in &self.state.shards {
            let _ = shard.call(ShardCommand::Shutdown, ProbeKind::None);
        }
        for j in self.frontline_joins.drain(..) {
            let _ = j.join();
        }
        for j in self.logistics_joins.drain(..) {
            let _ = j.join();
        }
        let _ = fs::remove_file(&self.uds_path);
    }
}

impl Drop for MetatronServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}
