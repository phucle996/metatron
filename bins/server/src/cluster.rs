use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use metatron_backup::{BackupChunkConfig, DEFAULT_ZSTD_LEVEL};
use metatron_config::MetatronConfig;
use metatron_core::{
    MetatronError, NamespaceMode, NsId, ReplRole, ReplicationMode, Result, epoch_millis,
    route_key_core, route_key_slot, route_queue_core, route_queue_slot,
};
use metatron_engine::{SnapshotItem, route_wal_record_core};
use metatron_raft::{
    ClusterMetadataState, MetaCommand, PersistedRaftState, RaftAction, RaftConfig, RaftMsg,
    RaftNode, RaftRole, durable_group_key, load_raft_state, save_raft_state,
};
use metatron_repl::{
    PrimaryShardRepl, ReplAckMsg, ReplFenceMsg, ReplSnapshotChunkMsg, decode_snapshot_chunk,
};
use metatron_wal::{WalOp, WalRecord};
use metatron_wire::{
    ClusterDurableGroupStatus, ClusterNodeEndpoint, ClusterNodeStatus, ClusterSlotsResp,
    ClusterStatusResp, DurablePartitionRoute, ReplGroupStatus, ReplStatusResp,
};
use serde::{Deserialize, Serialize};

use crate::dispatch::ServerState;
use crate::shard_host::{ProbeKind, ShardCommand, ShardResponse};

const MAX_PEER_FRAME_LEN: usize = 32 * 1024 * 1024;
const TICK_STEP_MS: u64 = 10;
const PROPOSAL_TIMEOUT_MS: u64 = 5_000;
const CONTROL_LANE: u16 = u16::MAX;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireWalEntry {
    lsn: u64,
    ns_id: u32,
    op: u8,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum PeerWireMsg {
    Raft(RaftMsg),
    NodeAnnounce {
        node_id: u32,
        client_addr: String,
        peer_addr: String,
        core_count: u16,
    },
    ReplAppend {
        ns_id: u32,
        #[serde(default)]
        partition_id: u16,
        term_epoch: u64,
        shard_id: u16,
        entries: Vec<WireWalEntry>,
    },
    ReplSnapshot {
        ns_id: u32,
        #[serde(default)]
        partition_id: u16,
        term_epoch: u64,
        shard_id: u16,
        snapshot_lsn: u64,
        chunk_seq: u32,
        is_last: bool,
        raw_len: u32,
        crc32c: u32,
        compressed: Vec<u8>,
    },
    ReplAck {
        ns_id: u32,
        #[serde(default)]
        partition_id: u16,
        replica_node_id: u32,
        term_epoch: u64,
        shard_id: u16,
        applied_lsn: u64,
    },
    ReplFence {
        ns_id: u32,
        #[serde(default)]
        partition_id: u16,
        new_epoch: u64,
        new_primary_node_id: u32,
    },
}

#[derive(Default)]
struct ReplicaGroupState {
    term_epoch: u64,
    applied_lsn: u64,
    shard_applied_lsn: BTreeMap<u16, u64>,
    pending_snapshot: Vec<SnapshotItem>,
}

struct ClusterInner {
    raft: RaftNode,
    meta: ClusterMetadataState,
    peer_addrs: BTreeMap<u32, String>,
    last_peer_seen_ms: BTreeMap<u32, u64>,
    primary_repl: BTreeMap<(u64, u16), PrimaryShardRepl>,
    primary_next_lsn: BTreeMap<(u64, u16), u64>,
    replica_repl: BTreeMap<u64, ReplicaGroupState>,
    fenced_epochs: BTreeMap<u64, u64>,
    pending_proposals: BTreeMap<u64, SyncSender<Result<()>>>,
}

enum LocalEffect {
    ApplyCommand(MetaCommand),
    InstallFullState(ClusterMetadataState),
    ReconcileGroups,
}

type PeerLaneSlot = Arc<Mutex<Option<TcpStream>>>;

struct PeerPool {
    lanes: Mutex<BTreeMap<(String, u16), PeerLaneSlot>>,
}

impl PeerPool {
    fn new() -> Self {
        Self {
            lanes: Mutex::new(BTreeMap::new()),
        }
    }

    fn send(&self, addr: &str, msg: &PeerWireMsg) {
        self.send_lane(addr, CONTROL_LANE, msg);
    }

    fn send_lane(&self, addr: &str, lane: u16, msg: &PeerWireMsg) {
        let Ok(encoded) = serde_json::to_vec(msg) else {
            return;
        };
        let Ok(len_u32) = u32::try_from(encoded.len()) else {
            return;
        };
        let mut frame = Vec::with_capacity(4 + encoded.len());
        frame.extend_from_slice(&len_u32.to_le_bytes());
        frame.extend_from_slice(&encoded);

        let lane_lock = {
            let Ok(mut map) = self.lanes.lock() else {
                return;
            };
            Arc::clone(
                map.entry((addr.to_owned(), lane))
                    .or_insert_with(|| Arc::new(Mutex::new(None))),
            )
        };

        let Ok(mut guard) = lane_lock.lock() else {
            return;
        };
        if let Some(stream) = guard.as_mut()
            && stream.write_all(&frame).is_ok()
        {
            return;
        }
        *guard = None;

        let Ok(sock_addr) = addr.parse::<SocketAddr>() else {
            return;
        };
        if let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(150)) {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
            if stream.write_all(&frame).is_ok() {
                *guard = Some(stream);
            }
        }
    }
}

pub struct ClusterCoordinator {
    node_id: u32,
    core_count: u16,
    client_addr: String,
    peer_addr: SocketAddr,
    raft_state_path: PathBuf,
    backlog_max_bytes: usize,
    semisync_timeout_ms: u64,
    liveness_timeout_ms: u64,
    inner: Mutex<ClusterInner>,
    semisync_notify: (Mutex<u64>, Condvar),
    pool: PeerPool,
}

pub struct ClusterRuntimeHandles {
    pub coordinator: Arc<ClusterCoordinator>,
    pub peer_addr: SocketAddr,
    pub joins: Vec<JoinHandle<()>>,
}

impl ClusterCoordinator {
    pub fn bind_and_init(
        config: &MetatronConfig,
        listen_addr: SocketAddr,
        core_count: u16,
    ) -> Result<Self> {
        let node_id = u32::from(config.node_id);
        let listener_addr: SocketAddr = config.cluster.peer_addr.parse().map_err(|e| {
            MetatronError::InvalidArgument(format!(
                "invalid cluster.peer_addr '{}': {e}",
                config.cluster.peer_addr
            ))
        })?;
        let client_addr = if config.cluster.advertise_client_addr.is_empty() {
            listen_addr.to_string()
        } else {
            config.cluster.advertise_client_addr.clone()
        };

        let mut remote_peers = Vec::new();
        let mut peer_addrs = BTreeMap::new();
        peer_addrs.insert(node_id, listener_addr.to_string());
        for p in &config.cluster.peers {
            if p.node_id != node_id && !remote_peers.contains(&p.node_id) {
                remote_peers.push(p.node_id);
            }
            peer_addrs.insert(p.node_id, p.peer_addr.clone());
        }
        remote_peers.sort_unstable();

        let raft_cfg = RaftConfig {
            node_id,
            peers: remote_peers,
            heartbeat_interval_ms: config.cluster.heartbeat_ms,
            election_timeout_min_ms: config.cluster.election_timeout_min_ms,
            election_timeout_max_ms: config.cluster.election_timeout_max_ms,
        };

        let raft_state_path = config
            .data_dir
            .join("ns")
            .join("0000")
            .join("raft_state.bin");

        let (raft, meta) = if let Some(persisted) = load_raft_state(&raft_state_path)? {
            let mut m = if let Some(ref snap) = persisted.snapshot {
                serde_json::from_slice::<ClusterMetadataState>(&snap.data).unwrap_or_default()
            } else {
                ClusterMetadataState::new()
            };
            for entry in &persisted.log {
                let _ = m.apply(&entry.command);
            }
            let r = RaftNode::restore(
                raft_cfg,
                persisted.current_term,
                persisted.voted_for,
                persisted.log,
                persisted.snapshot,
            );
            (r, m)
        } else {
            (RaftNode::new(raft_cfg), ClusterMetadataState::new())
        };

        let backlog_max_bytes =
            (config.cluster.repl_backlog_mb as usize).saturating_mul(1024 * 1024);
        let liveness_timeout_ms = config
            .cluster
            .election_timeout_max_ms
            .saturating_mul(4)
            .max(1_500);

        Ok(Self {
            node_id,
            core_count,
            client_addr,
            peer_addr: listener_addr,
            raft_state_path,
            backlog_max_bytes,
            semisync_timeout_ms: config.cluster.semisync_timeout_ms,
            liveness_timeout_ms,
            inner: Mutex::new(ClusterInner {
                raft,
                meta,
                peer_addrs,
                last_peer_seen_ms: BTreeMap::new(),
                primary_repl: BTreeMap::new(),
                primary_next_lsn: BTreeMap::new(),
                replica_repl: BTreeMap::new(),
                fenced_epochs: BTreeMap::new(),
                pending_proposals: BTreeMap::new(),
            }),
            semisync_notify: (Mutex::new(0), Condvar::new()),
            pool: PeerPool::new(),
        })
    }

    pub fn spawn_threads(
        self: &Arc<Self>,
        state: Arc<ServerState>,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<Vec<JoinHandle<()>>> {
        let listener = TcpListener::bind(self.peer_addr)?;
        listener.set_nonblocking(true)?;

        let mut joins = Vec::new();

        let accept_coord = Arc::clone(self);
        let accept_state = Arc::clone(&state);
        let accept_stop = Arc::clone(&stop_flag);
        joins.push(
            thread::Builder::new()
                .name(format!("metatron-cluster-accept-{}", self.node_id))
                .spawn(move || {
                    while !accept_stop.load(Ordering::Acquire) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let _ = stream.set_nodelay(true);
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                                let c = Arc::clone(&accept_coord);
                                let s = Arc::clone(&accept_state);
                                let f = Arc::clone(&accept_stop);
                                let _ = thread::Builder::new()
                                    .name(format!("metatron-cluster-peer-{}", c.node_id))
                                    .spawn(move || {
                                        handle_peer_stream(stream, c, s, f);
                                    });
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(10));
                            }
                            Err(_) => {
                                thread::sleep(Duration::from_millis(20));
                            }
                        }
                    }
                })?,
        );

        let tick_coord = Arc::clone(self);
        let tick_state = Arc::clone(&state);
        let tick_stop = Arc::clone(&stop_flag);
        joins.push(
            thread::Builder::new()
                .name(format!("metatron-cluster-tick-{}", self.node_id))
                .spawn(move || {
                    let mut last_announce = Instant::now() - Duration::from_secs(1);
                    while !tick_stop.load(Ordering::Acquire) {
                        tick_coord.on_tick(&tick_state);
                        if last_announce.elapsed() >= Duration::from_millis(120) {
                            tick_coord.maybe_announce_and_check_liveness(&tick_state);
                            last_announce = Instant::now();
                        }
                        thread::sleep(Duration::from_millis(TICK_STEP_MS));
                    }
                })?,
        );

        Ok(joins)
    }

    pub fn node_id(&self) -> u32 {
        self.node_id
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn is_leader(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|g| g.raft.role() == RaftRole::Leader)
    }

    pub fn leader_client_hint(&self) -> Option<String> {
        let g = self.inner.lock().ok()?;
        let lid = g.raft.leader_id()?;
        g.meta.nodes.get(&lid).map(|n| n.client_addr.clone())
    }

    pub fn propose_and_wait(&self, state: &ServerState, cmd: MetaCommand) -> Result<()> {
        let (tx, rx) = mpsc::sync_channel::<Result<()>>(1);
        let (outbound, effects, persist_snap) = {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| MetatronError::Internal("cluster lock poisoned".into()))?;
            if g.raft.role() != RaftRole::Leader {
                let hint = g
                    .raft
                    .leader_id()
                    .and_then(|lid| g.meta.nodes.get(&lid).map(|n| n.client_addr.clone()));
                return Err(MetatronError::NotLeader { leader_hint: hint });
            }
            let (idx, actions) = g.raft.propose(cmd)?;
            g.pending_proposals.insert(idx, tx);
            self.process_actions_locked(&mut g, actions)
        };

        self.flush_side_effects(state, outbound, effects, persist_snap);

        rx.recv_timeout(Duration::from_millis(PROPOSAL_TIMEOUT_MS))
            .map_err(|_| MetatronError::Busy("cluster metadata proposal timed out".into()))?
    }

    pub fn check_data_routing(
        &self,
        ns_id: NsId,
        slot: u16,
        is_write: bool,
        allow_read_replica: bool,
    ) -> Result<u16> {
        let g = self
            .inner
            .lock()
            .map_err(|_| MetatronError::Internal("cluster lock poisoned".into()))?;

        let part = g.meta.durable_partition_for_slot(ns_id.0, slot);
        let gkey = durable_group_key(ns_id.0, part);
        if let Some(group) = g.meta.durable_groups.get(&gkey) {
            let fenced = g
                .fenced_epochs
                .get(&gkey)
                .is_some_and(|&ep| ep >= group.term_epoch && group.primary_node != self.node_id);
            if fenced {
                let target = g
                    .meta
                    .nodes
                    .get(&group.primary_node)
                    .map(|n| n.client_addr.clone());
                return Err(MetatronError::NotLeader {
                    leader_hint: target,
                });
            }
            if g.primary_repl
                .get(&(gkey, 0))
                .is_some_and(|prim| prim.role() == ReplRole::Fenced)
            {
                let target = g
                    .meta
                    .nodes
                    .get(&group.primary_node)
                    .map(|n| n.client_addr.clone());
                return Err(MetatronError::NotLeader {
                    leader_hint: target,
                });
            }
            if group.primary_node == self.node_id {
                return Ok(part);
            }
            if !is_write && allow_read_replica && group.replica_nodes.contains(&self.node_id) {
                return Ok(part);
            }
            let target = g
                .meta
                .nodes
                .get(&group.primary_node)
                .map(|n| n.client_addr.clone())
                .unwrap_or_default();
            return Err(MetatronError::Moved {
                epoch: g.meta.topology_epoch,
                slot,
                target,
            });
        }

        if let Some(ns_entry) = g.meta.namespaces.get(&ns_id.0)
            && ns_entry.spec.mode == NamespaceMode::Ephemeral
            && let Some(owner) = g.meta.slot_owner(slot)
            && owner != self.node_id
            && let Some(target) = g.meta.owner_client_addr(owner)
        {
            return Err(MetatronError::Moved {
                epoch: g.meta.topology_epoch,
                slot,
                target: target.to_owned(),
            });
        }

        Ok(0)
    }

    pub fn dispatch_captured_wal_batch(
        &self,
        shard_id: usize,
        captured: Vec<(u16, WalRecord)>,
    ) -> Vec<(u64, u16, u64)> {
        if captured.is_empty() {
            return Vec::new();
        }
        let sid = shard_id as u16;
        let mut by_group: BTreeMap<(u32, u16), Vec<WalRecord>> = BTreeMap::new();
        for (part, rec) in captured {
            by_group.entry((rec.ns_id.0, part)).or_default().push(rec);
        }

        let mut outbound: Vec<(String, PeerWireMsg)> = Vec::new();
        let mut semisync_targets: Vec<(u64, u16, u64)> = Vec::new();

        {
            let Ok(mut g) = self.inner.lock() else {
                return Vec::new();
            };
            let inner = &mut *g;

            for ((ns_id, part), records) in by_group {
                let gkey = durable_group_key(ns_id, part);
                let Some(dg) = inner.meta.durable_groups.get(&gkey) else {
                    continue;
                };
                if dg.primary_node != self.node_id {
                    continue;
                }
                let term_epoch = dg.term_epoch;
                let mode = inner
                    .meta
                    .namespaces
                    .get(&ns_id)
                    .map_or(ReplicationMode::Async, |e| e.replication_mode);
                let replicas: Vec<String> = dg
                    .replica_nodes
                    .iter()
                    .filter_map(|&rid| {
                        let info = inner.meta.nodes.get(&rid)?;
                        if info.alive {
                            Some(info.peer_addr.clone())
                        } else {
                            None
                        }
                    })
                    .collect();

                let next_lsn = inner.primary_next_lsn.entry((gkey, sid)).or_insert(0);
                let prim = inner.primary_repl.entry((gkey, sid)).or_insert_with(|| {
                    PrimaryShardRepl::new(sid, term_epoch, self.backlog_max_bytes)
                });
                let mut entries = Vec::with_capacity(records.len());
                let mut max_lsn = 0u64;
                for mut rec in records {
                    *next_lsn = next_lsn.saturating_add(1);
                    rec.lsn = *next_lsn;
                    max_lsn = rec.lsn;
                    entries.push(WireWalEntry {
                        lsn: rec.lsn,
                        ns_id: rec.ns_id.0,
                        op: rec.op as u8,
                        payload: rec.payload.clone(),
                    });
                    if prim.record_wal(rec).is_err() {
                        entries.clear();
                        break;
                    }
                }
                if entries.is_empty() || replicas.is_empty() {
                    continue;
                }
                let msg = PeerWireMsg::ReplAppend {
                    ns_id,
                    partition_id: part,
                    term_epoch,
                    shard_id: sid,
                    entries,
                };
                for addr in replicas {
                    outbound.push((addr, msg.clone()));
                }
                if mode == ReplicationMode::SemiSync && max_lsn > 0 {
                    semisync_targets.push((gkey, sid, max_lsn));
                }
            }
        }

        for (addr, msg) in outbound {
            self.pool.send_lane(&addr, sid, &msg);
        }

        semisync_targets
    }

    pub fn wait_semisync_batch(&self, targets: &[(u64, u16, u64)]) {
        if targets.is_empty() {
            return;
        }
        let deadline = Instant::now() + Duration::from_millis(self.semisync_timeout_ms);
        let (lock, cv) = &self.semisync_notify;
        let Ok(mut seq) = lock.lock() else {
            return;
        };
        loop {
            let all_ok = self.inner.lock().ok().is_some_and(|g| {
                targets.iter().all(|&(gkey, sid, lsn)| {
                    g.primary_repl
                        .get(&(gkey, sid))
                        .is_some_and(|p| p.is_semisync_satisfied(lsn, 1))
                })
            });
            if all_ok {
                break;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let Ok((next_seq, _)) = cv.wait_timeout(seq, rem.min(Duration::from_millis(25))) else {
                break;
            };
            seq = next_seq;
        }
    }

    pub fn cluster_status(&self) -> Result<ClusterStatusResp> {
        let g = self
            .inner
            .lock()
            .map_err(|_| MetatronError::Internal("cluster lock poisoned".into()))?;
        let raft_role = match g.raft.role() {
            RaftRole::Follower => "Follower",
            RaftRole::Candidate => "Candidate",
            RaftRole::Leader => "Leader",
        }
        .to_owned();

        let nodes = g
            .meta
            .nodes
            .values()
            .map(|n| ClusterNodeStatus {
                node_id: n.node_id,
                client_addr: n.client_addr.clone(),
                peer_addr: n.peer_addr.clone(),
                core_count: n.core_count,
                alive: n.alive,
            })
            .collect();

        let durable_groups = g
            .meta
            .durable_groups
            .values()
            .map(|dg| {
                let (mode, rf) = g
                    .meta
                    .namespaces
                    .get(&dg.ns_id)
                    .map_or((ReplicationMode::None, 1), |e| {
                        (e.replication_mode, e.replication_factor)
                    });
                ClusterDurableGroupStatus {
                    ns_id: NsId(dg.ns_id),
                    partition_id: dg.partition_id,
                    term_epoch: dg.term_epoch,
                    primary_node: dg.primary_node,
                    replica_nodes: dg.replica_nodes.clone(),
                    replication_mode: mode,
                    replication_factor: rf,
                }
            })
            .collect();

        Ok(ClusterStatusResp {
            cluster_enabled: true,
            node_id: self.node_id,
            raft_role,
            raft_term: g.raft.current_term(),
            leader_id: g.raft.leader_id(),
            topology_epoch: g.meta.topology_epoch,
            nodes,
            durable_groups,
        })
    }

    pub fn cluster_slots(&self) -> Result<ClusterSlotsResp> {
        let g = self
            .inner
            .lock()
            .map_err(|_| MetatronError::Internal("cluster lock poisoned".into()))?;
        let nodes = g
            .meta
            .nodes
            .values()
            .map(|n| ClusterNodeEndpoint {
                node_id: n.node_id,
                client_addr: n.client_addr.clone(),
                alive: n.alive,
            })
            .collect();
        let durable_routes = g
            .meta
            .durable_groups
            .values()
            .map(|dg| {
                let total_partitions = g
                    .meta
                    .namespaces
                    .get(&dg.ns_id)
                    .map_or(1, |e| e.durable_partitions.max(1));
                DurablePartitionRoute {
                    ns_id: NsId(dg.ns_id),
                    partition_id: dg.partition_id,
                    total_partitions,
                    primary_node: dg.primary_node,
                    replica_nodes: dg.replica_nodes.clone(),
                }
            })
            .collect();
        Ok(ClusterSlotsResp {
            topology_epoch: g.meta.topology_epoch,
            slot_owners: g.meta.slot_owners.clone(),
            nodes,
            durable_routes,
        })
    }

    pub fn repl_status(&self) -> Result<ReplStatusResp> {
        let g = self
            .inner
            .lock()
            .map_err(|_| MetatronError::Internal("cluster lock poisoned".into()))?;
        let mut groups = Vec::new();
        for (&gkey, dg) in &g.meta.durable_groups {
            let (role, local_lsn, peer_lsns) = if dg.primary_node == self.node_id {
                let mut total_lsn = 0u64;
                let mut peer_totals: BTreeMap<u32, u64> = BTreeMap::new();
                let mut role_str = "Primary".to_owned();
                for (&(k, _), p) in &g.primary_repl {
                    if k == gkey {
                        role_str = format!("{:?}", p.role());
                        total_lsn = total_lsn.saturating_add(p.latest_lsn());
                        for (&pid, prog) in p.peers() {
                            *peer_totals.entry(pid).or_insert(0) = peer_totals
                                .get(&pid)
                                .copied()
                                .unwrap_or(0)
                                .saturating_add(prog.acked_lsn);
                        }
                    }
                }
                (role_str, total_lsn, peer_totals.into_iter().collect())
            } else if dg.replica_nodes.contains(&self.node_id) {
                let lsn = g.replica_repl.get(&gkey).map_or(0, |r| r.applied_lsn);
                ("Replica".to_owned(), lsn, Vec::new())
            } else {
                ("Observer".to_owned(), 0, Vec::new())
            };
            groups.push(ReplGroupStatus {
                ns_id: NsId(dg.ns_id),
                partition_id: dg.partition_id,
                term_epoch: dg.term_epoch,
                role,
                primary_node: dg.primary_node,
                local_lsn,
                peer_lsns,
            });
        }
        Ok(ReplStatusResp {
            node_id: self.node_id,
            groups,
        })
    }

    fn on_tick(&self, state: &ServerState) {
        let (outbound, effects, persist_snap) = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            let actions = g.raft.tick(TICK_STEP_MS);
            self.process_actions_locked(&mut g, actions)
        };
        self.flush_side_effects(state, outbound, effects, persist_snap);
    }

    fn maybe_announce_and_check_liveness(&self, state: &ServerState) {
        let now = epoch_millis();
        let (to_propose, announce_target, dead_nodes) = {
            let Ok(g) = self.inner.lock() else {
                return;
            };
            let self_registered = g
                .meta
                .nodes
                .get(&self.node_id)
                .is_some_and(|n| n.alive && n.client_addr == self.client_addr);

            let is_leader = g.raft.role() == RaftRole::Leader;
            let to_propose = if is_leader && !self_registered {
                Some(MetaCommand::RegisterNode {
                    node_id: self.node_id,
                    client_addr: self.client_addr.clone(),
                    peer_addr: self.peer_addr.to_string(),
                    core_count: self.core_count,
                    now_ms: now,
                })
            } else {
                None
            };

            let announce_target = if !is_leader && !self_registered {
                g.raft
                    .leader_id()
                    .and_then(|lid| g.peer_addrs.get(&lid).cloned())
            } else {
                None
            };

            let mut dead = Vec::new();
            if is_leader {
                for n in g.meta.nodes.values() {
                    if n.node_id == self.node_id || !n.alive {
                        continue;
                    }
                    if let Some(&last_seen) = g.last_peer_seen_ms.get(&n.node_id)
                        && now.saturating_sub(last_seen) >= self.liveness_timeout_ms
                    {
                        dead.push(n.node_id);
                    }
                }
            }
            (to_propose, announce_target, dead)
        };

        if let Some(cmd) = to_propose {
            self.propose_fire_and_forget(state, cmd);
        }
        if let Some(addr) = announce_target {
            self.pool.send(
                &addr,
                &PeerWireMsg::NodeAnnounce {
                    node_id: self.node_id,
                    client_addr: self.client_addr.clone(),
                    peer_addr: self.peer_addr.to_string(),
                    core_count: self.core_count,
                },
            );
        }
        for dead_id in dead_nodes {
            self.propose_fire_and_forget(
                state,
                MetaCommand::MarkNodeAlive {
                    node_id: dead_id,
                    alive: false,
                    now_ms: now,
                },
            );
        }
    }

    fn propose_fire_and_forget(&self, state: &ServerState, cmd: MetaCommand) {
        let (outbound, effects, persist_snap) = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            if g.raft.role() != RaftRole::Leader {
                return;
            }
            let Ok((_, actions)) = g.raft.propose(cmd) else {
                return;
            };
            self.process_actions_locked(&mut g, actions)
        };
        self.flush_side_effects(state, outbound, effects, persist_snap);
    }

    fn handle_peer_msg(&self, state: &ServerState, msg: PeerWireMsg) {
        match msg {
            PeerWireMsg::Raft(raft_msg) => {
                let now = epoch_millis();
                let (outbound, effects, persist_snap) = {
                    let Ok(mut g) = self.inner.lock() else {
                        return;
                    };
                    let sender_id = match &raft_msg {
                        RaftMsg::RequestVote { candidate_id, .. } => *candidate_id,
                        RaftMsg::RequestVoteResp { from, .. } => *from,
                        RaftMsg::AppendEntries { leader_id, .. } => *leader_id,
                        RaftMsg::AppendEntriesResp { from, .. } => *from,
                        RaftMsg::InstallSnapshot { leader_id, .. } => *leader_id,
                        RaftMsg::InstallSnapshotResp { from, .. } => *from,
                    };
                    g.last_peer_seen_ms.insert(sender_id, now);
                    let actions = g.raft.step(raft_msg);
                    self.process_actions_locked(&mut g, actions)
                };
                self.flush_side_effects(state, outbound, effects, persist_snap);
            }
            PeerWireMsg::NodeAnnounce {
                node_id,
                client_addr,
                peer_addr,
                core_count,
            } => {
                let now = epoch_millis();
                let should_propose = {
                    let Ok(mut g) = self.inner.lock() else {
                        return;
                    };
                    g.peer_addrs.insert(node_id, peer_addr.clone());
                    g.last_peer_seen_ms.insert(node_id, now);
                    let already_ok = g
                        .meta
                        .nodes
                        .get(&node_id)
                        .is_some_and(|n| n.alive && n.client_addr == client_addr);
                    g.raft.role() == RaftRole::Leader && !already_ok
                };
                if should_propose {
                    self.propose_fire_and_forget(
                        state,
                        MetaCommand::RegisterNode {
                            node_id,
                            client_addr,
                            peer_addr,
                            core_count,
                            now_ms: now,
                        },
                    );
                }
            }
            PeerWireMsg::ReplAppend {
                ns_id,
                partition_id,
                term_epoch,
                shard_id,
                entries,
            } => {
                self.handle_repl_append(state, ns_id, partition_id, term_epoch, shard_id, entries);
            }
            PeerWireMsg::ReplSnapshot {
                ns_id,
                partition_id,
                term_epoch,
                shard_id,
                snapshot_lsn,
                chunk_seq,
                is_last,
                raw_len,
                crc32c,
                compressed,
            } => {
                let chunk = ReplSnapshotChunkMsg {
                    term_epoch,
                    shard_id,
                    snapshot_lsn,
                    chunk_seq,
                    is_last,
                    raw_len,
                    crc32c,
                    compressed,
                };
                self.handle_repl_snapshot(state, ns_id, partition_id, &chunk);
            }
            PeerWireMsg::ReplAck {
                ns_id,
                partition_id,
                replica_node_id,
                term_epoch,
                shard_id,
                applied_lsn,
            } => {
                let gkey = durable_group_key(ns_id, partition_id);
                {
                    let Ok(mut g) = self.inner.lock() else {
                        return;
                    };
                    if shard_id == CONTROL_LANE {
                        for (&(k, sid), prim) in &mut g.primary_repl {
                            if k == gkey {
                                let _ = prim.handle_ack(ReplAckMsg {
                                    replica_node_id,
                                    term_epoch,
                                    shard_id: sid,
                                    applied_lsn: 0,
                                });
                            }
                        }
                    } else if let Some(prim) = g.primary_repl.get_mut(&(gkey, shard_id)) {
                        let _ = prim.handle_ack(ReplAckMsg {
                            replica_node_id,
                            term_epoch,
                            shard_id,
                            applied_lsn,
                        });
                    }
                }
                let (lock, cv) = &self.semisync_notify;
                if let Ok(mut seq) = lock.lock() {
                    *seq = seq.wrapping_add(1);
                    cv.notify_all();
                }
            }
            PeerWireMsg::ReplFence {
                ns_id,
                partition_id,
                new_epoch,
                new_primary_node_id,
            } => {
                let gkey = durable_group_key(ns_id, partition_id);
                let Ok(mut g) = self.inner.lock() else {
                    return;
                };
                let entry = g.fenced_epochs.entry(gkey).or_insert(0);
                if new_epoch > *entry {
                    *entry = new_epoch;
                }
                for (&(k, _), prim) in &mut g.primary_repl {
                    if k == gkey {
                        let _ = prim.fence(ReplFenceMsg {
                            new_epoch,
                            new_primary_node_id,
                        });
                    }
                }
            }
        }
    }

    fn handle_repl_append(
        &self,
        state: &ServerState,
        ns_id: u32,
        partition_id: u16,
        term_epoch: u64,
        shard_id: u16,
        entries: Vec<WireWalEntry>,
    ) {
        let gkey = durable_group_key(ns_id, partition_id);
        let (records, max_lsn) = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            let rep = g.replica_repl.entry(gkey).or_default();
            if term_epoch < rep.term_epoch {
                return;
            }
            if term_epoch > rep.term_epoch {
                rep.term_epoch = term_epoch;
                rep.shard_applied_lsn.clear();
            }
            let prev_shard_lsn = rep.shard_applied_lsn.get(&shard_id).copied().unwrap_or(0);
            let mut recs = Vec::with_capacity(entries.len());
            let mut next_lsn = prev_shard_lsn;
            for e in entries {
                if e.lsn <= prev_shard_lsn {
                    continue;
                }
                let Ok(op) = WalOp::from_u8(e.op) else {
                    continue;
                };
                if e.lsn > next_lsn {
                    next_lsn = e.lsn;
                }
                recs.push(WalRecord {
                    lsn: e.lsn,
                    ns_id: NsId(e.ns_id),
                    op,
                    payload: e.payload,
                });
            }
            (recs, next_lsn)
        };

        if !records.is_empty() {
            let n_shards = state.shards.len().max(1);
            let mut per_core: Vec<Vec<WalRecord>> = (0..n_shards).map(|_| Vec::new()).collect();
            for rec in records {
                if let Some(local_core) = route_wal_record_core(&rec, n_shards) {
                    per_core[local_core].push(rec);
                } else {
                    for bucket in &mut per_core {
                        bucket.push(rec.clone());
                    }
                }
            }
            for (local_core, batch) in per_core.into_iter().enumerate() {
                if !batch.is_empty() {
                    let _ = state.shards[local_core]
                        .call(ShardCommand::ReplayWal(batch), ProbeKind::None);
                }
            }
        }

        let ack_target = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            let rep = g.replica_repl.entry(gkey).or_default();
            let entry = rep.shard_applied_lsn.entry(shard_id).or_insert(0);
            if max_lsn > *entry {
                *entry = max_lsn;
            }
            rep.applied_lsn = rep.shard_applied_lsn.values().copied().sum();
            g.meta
                .durable_groups
                .get(&gkey)
                .and_then(|dg| g.meta.nodes.get(&dg.primary_node))
                .map(|n| n.peer_addr.clone())
        };

        if let Some(addr) = ack_target {
            self.pool.send_lane(
                &addr,
                shard_id,
                &PeerWireMsg::ReplAck {
                    ns_id,
                    partition_id,
                    replica_node_id: self.node_id,
                    term_epoch,
                    shard_id,
                    applied_lsn: max_lsn,
                },
            );
        }
    }

    fn handle_repl_snapshot(
        &self,
        state: &ServerState,
        ns_id: u32,
        partition_id: u16,
        chunk: &ReplSnapshotChunkMsg,
    ) {
        let gkey = durable_group_key(ns_id, partition_id);
        let Ok(items) = decode_snapshot_chunk(chunk) else {
            return;
        };
        let to_import = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            let rep = g.replica_repl.entry(gkey).or_default();
            if chunk.term_epoch < rep.term_epoch {
                return;
            }
            if chunk.term_epoch > rep.term_epoch || chunk.chunk_seq == 0 {
                rep.term_epoch = chunk.term_epoch;
                rep.pending_snapshot.clear();
            }
            rep.pending_snapshot.extend(items);
            if chunk.is_last {
                rep.applied_lsn = chunk.snapshot_lsn;
                rep.shard_applied_lsn.clear();
                Some(std::mem::take(&mut rep.pending_snapshot))
            } else {
                None
            }
        };

        if let Some(all_items) = to_import {
            let n_shards = state.shards.len().max(1);
            let mut per_core: Vec<Vec<SnapshotItem>> = (0..n_shards).map(|_| Vec::new()).collect();
            let mut ns_items = Vec::new();
            for item in all_items {
                match item {
                    SnapshotItem::Namespace(spec) => ns_items.push(SnapshotItem::Namespace(spec)),
                    SnapshotItem::Entry {
                        ns_id,
                        kind,
                        pinned,
                        expire_ms,
                        key,
                        val,
                    } => {
                        let c = route_key_core(ns_id, &key, n_shards);
                        per_core[c].push(SnapshotItem::Entry {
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
                        state: st,
                        attempts,
                        max_retries,
                        timestamp_ms,
                        fencing_token,
                        dedup_key,
                        payload,
                    } => {
                        let c = route_queue_core(ns_id, queue.as_bytes(), n_shards);
                        per_core[c].push(SnapshotItem::QueueJob {
                            ns_id,
                            queue,
                            job_id,
                            priority,
                            state: st,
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
            for (cid, mut batch) in per_core.into_iter().enumerate() {
                let mut full = ns_items.clone();
                full.append(&mut batch);
                if !full.is_empty() {
                    let _ =
                        state.shards[cid].call(ShardCommand::ImportSnapshot(full), ProbeKind::None);
                }
            }
            let ack_target = self.inner.lock().ok().and_then(|g| {
                g.meta
                    .durable_groups
                    .get(&gkey)
                    .and_then(|dg| g.meta.nodes.get(&dg.primary_node))
                    .map(|n| n.peer_addr.clone())
            });
            if let Some(addr) = ack_target {
                self.pool.send(
                    &addr,
                    &PeerWireMsg::ReplAck {
                        ns_id,
                        partition_id,
                        replica_node_id: self.node_id,
                        term_epoch: chunk.term_epoch,
                        shard_id: chunk.shard_id,
                        applied_lsn: chunk.snapshot_lsn,
                    },
                );
            }
        }
    }

    fn process_actions_locked(
        &self,
        g: &mut ClusterInner,
        actions: Vec<RaftAction>,
    ) -> (
        Vec<(String, PeerWireMsg)>,
        Vec<LocalEffect>,
        Option<PersistedRaftState>,
    ) {
        let mut outbound = Vec::new();
        let mut effects = Vec::new();
        let mut need_persist = false;

        for action in actions {
            match action {
                RaftAction::Send { to, msg } => {
                    if let Some(addr) = g
                        .meta
                        .nodes
                        .get(&to)
                        .map(|n| n.peer_addr.clone())
                        .or_else(|| g.peer_addrs.get(&to).cloned())
                    {
                        outbound.push((addr, PeerWireMsg::Raft(msg)));
                    }
                }
                RaftAction::Persist => {
                    need_persist = true;
                }
                RaftAction::BecameLeader { .. } => {}
                RaftAction::Apply { entry } => {
                    let res = g.meta.apply(&entry.command);
                    let missing_addrs: Vec<(u32, String)> = g
                        .meta
                        .nodes
                        .values()
                        .filter(|n| !g.peer_addrs.contains_key(&n.node_id))
                        .map(|n| (n.node_id, n.peer_addr.clone()))
                        .collect();
                    for (nid, addr) in missing_addrs {
                        g.peer_addrs.insert(nid, addr);
                    }
                    if res.is_ok() {
                        effects.push(LocalEffect::ApplyCommand(entry.command));
                    }
                    if let Some(waiter) = g.pending_proposals.remove(&entry.index) {
                        let _ = waiter.send(res);
                    }
                }
                RaftAction::InstallSnapshot { snapshot } => {
                    if let Ok(state) =
                        serde_json::from_slice::<ClusterMetadataState>(&snapshot.data)
                    {
                        g.meta = state.clone();
                        for n in g.meta.nodes.values() {
                            g.peer_addrs.insert(n.node_id, n.peer_addr.clone());
                        }
                        effects.push(LocalEffect::InstallFullState(state));
                    }
                }
            }
        }

        if !effects.is_empty() {
            effects.push(LocalEffect::ReconcileGroups);
        }

        let persist_snap = if need_persist {
            Some(PersistedRaftState {
                current_term: g.raft.current_term(),
                voted_for: g.raft.voted_for(),
                log: g.raft.log_entries().to_vec(),
                snapshot: g.raft.snapshot().cloned(),
            })
        } else {
            None
        };

        (outbound, effects, persist_snap)
    }

    fn flush_side_effects(
        &self,
        state: &ServerState,
        outbound: Vec<(String, PeerWireMsg)>,
        effects: Vec<LocalEffect>,
        persist_snap: Option<PersistedRaftState>,
    ) {
        if let Some(snap) = persist_snap {
            let _ = save_raft_state(&self.raft_state_path, &snap);
        }

        for eff in effects {
            match eff {
                LocalEffect::ApplyCommand(cmd) => self.apply_local_command(state, &cmd),
                LocalEffect::InstallFullState(meta) => self.apply_full_metadata(state, &meta),
                LocalEffect::ReconcileGroups => self.reconcile_local_durable_groups(state),
            }
        }

        for (addr, msg) in outbound {
            self.pool.send(&addr, &msg);
        }
    }

    fn apply_local_command(&self, state: &ServerState, cmd: &MetaCommand) {
        match cmd {
            MetaCommand::CreateNamespace { spec, .. } => {
                if let Ok(mut cat) = state.catalog.write() {
                    let _ = cat.upsert(spec.clone());
                }
                for shard in &state.shards {
                    let _ = shard.call(
                        ShardCommand::RegisterNamespace(spec.clone()),
                        ProbeKind::None,
                    );
                }
            }
            MetaCommand::DropNamespace { ns_id } => {
                let id = NsId(*ns_id);
                if let Ok(mut cat) = state.catalog.write() {
                    let _ = cat.remove(id);
                }
                for shard in &state.shards {
                    let _ = shard.call(ShardCommand::DropNamespace(id), ProbeKind::None);
                }
            }
            MetaCommand::UpsertUserGrant {
                username,
                password_salt,
                password_hash,
                ns_id,
                perms,
            } => {
                let salt_arr = password_salt
                    .as_ref()
                    .and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok());
                let hash_arr = password_hash
                    .as_ref()
                    .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok());
                if let Ok(mut id_store) = state.identity.write() {
                    let _ = id_store.apply_replicated_grant(
                        username,
                        salt_arr,
                        hash_arr,
                        NsId(*ns_id),
                        *perms,
                    );
                }
            }
            MetaCommand::RevokeUserGrant { username, ns_id } => {
                if let Ok(mut id_store) = state.identity.write() {
                    let _ = id_store.apply_replicated_revoke(username, NsId(*ns_id));
                }
            }
            MetaCommand::PromoteDurablePrimary {
                ns_id,
                partition_id,
                new_primary,
                ..
            } => {
                if *new_primary == self.node_id {
                    self.broadcast_fence(*ns_id, *partition_id);
                }
            }
            MetaCommand::RegisterNode { .. }
            | MetaCommand::MarkNodeAlive { .. }
            | MetaCommand::RemoveNode { .. }
            | MetaCommand::ReportReplicaLsn { .. } => {}
        }
    }

    fn apply_full_metadata(&self, state: &ServerState, meta: &ClusterMetadataState) {
        for entry in meta.namespaces.values() {
            if let Ok(mut cat) = state.catalog.write() {
                let _ = cat.upsert(entry.spec.clone());
            }
            for shard in &state.shards {
                let _ = shard.call(
                    ShardCommand::RegisterNamespace(entry.spec.clone()),
                    ProbeKind::None,
                );
            }
        }
        if let Ok(mut id_store) = state.identity.write() {
            for user in meta.users.values() {
                let salt = <[u8; 16]>::try_from(user.password_salt.as_slice()).ok();
                let hash = <[u8; 32]>::try_from(user.password_hash.as_slice()).ok();
                for (&ns_id, &perms) in &user.grants {
                    let _ = id_store.apply_replicated_grant(
                        &user.username,
                        salt,
                        hash,
                        NsId(ns_id),
                        perms,
                    );
                }
            }
        }
    }

    fn reconcile_local_durable_groups(&self, state: &ServerState) {
        let (max_epoch, any_local_primary, fence_targets, snapshot_targets) = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            let inner = &mut *g;
            let mut max_ep = 0u64;
            let mut any_prim = false;
            let mut to_fence = Vec::new();
            let mut to_snap = Vec::new();

            let groups: Vec<_> = inner
                .meta
                .durable_groups
                .iter()
                .map(|(&k, v)| (k, v.clone()))
                .collect();
            for (gkey, dg) in groups {
                max_ep = max_ep.max(dg.term_epoch);
                if dg.primary_node == self.node_id {
                    any_prim = true;
                    let prim = inner.primary_repl.entry((gkey, 0)).or_insert_with(|| {
                        PrimaryShardRepl::new(0, dg.term_epoch, self.backlog_max_bytes)
                    });
                    let need_reset =
                        dg.term_epoch > prim.term_epoch() || prim.role() != ReplRole::Primary;
                    if need_reset {
                        for (&(k, sid), p) in &mut inner.primary_repl {
                            if k == gkey {
                                *p = PrimaryShardRepl::new(
                                    sid,
                                    dg.term_epoch,
                                    self.backlog_max_bytes,
                                );
                            }
                        }
                        for (&(k, _), lsn) in &mut inner.primary_next_lsn {
                            if k == gkey {
                                *lsn = 0;
                            }
                        }
                        for (&nid, info) in &inner.meta.nodes {
                            if nid != self.node_id && info.alive {
                                to_fence.push((
                                    info.peer_addr.clone(),
                                    PeerWireMsg::ReplFence {
                                        ns_id: dg.ns_id,
                                        partition_id: dg.partition_id,
                                        new_epoch: dg.term_epoch,
                                        new_primary_node_id: self.node_id,
                                    },
                                ));
                            }
                        }
                    }
                    let snap_lsn: u64 = inner
                        .primary_repl
                        .iter()
                        .filter(|((k, _), _)| *k == gkey)
                        .map(|(_, p)| p.latest_lsn())
                        .sum();
                    let total_parts = inner
                        .meta
                        .namespaces
                        .get(&dg.ns_id)
                        .map_or(1, |e| e.durable_partitions.max(1));
                    let prim0 = inner.primary_repl.get(&(gkey, 0));
                    for &rid in &dg.replica_nodes {
                        let needs_catchup = prim0.is_none_or(|p| {
                            p.peers()
                                .get(&rid)
                                .is_none_or(|prog| prog.acked_epoch < dg.term_epoch)
                        });
                        if needs_catchup
                            && let Some(info) = inner.meta.nodes.get(&rid)
                            && info.alive
                        {
                            to_snap.push((
                                NsId(dg.ns_id),
                                dg.partition_id,
                                total_parts,
                                info.peer_addr.clone(),
                                dg.term_epoch,
                                snap_lsn,
                            ));
                        }
                    }
                } else {
                    for (&(k, _), prim) in &mut inner.primary_repl {
                        if k == gkey {
                            let _ = prim.fence(ReplFenceMsg {
                                new_epoch: dg.term_epoch.max(prim.term_epoch() + 1),
                                new_primary_node_id: dg.primary_node,
                            });
                        }
                    }
                }
            }
            (max_ep, any_prim, to_fence, to_snap)
        };

        for shard in &state.shards {
            if max_epoch > 0 {
                let _ = shard.call(ShardCommand::SetFencingEpoch(max_epoch), ProbeKind::None);
            }
            let _ = shard.call(
                ShardCommand::SetWalCapture(any_local_primary),
                ProbeKind::None,
            );
        }

        for (addr, msg) in fence_targets {
            self.pool.send(&addr, &msg);
        }

        for (ns_id, part, total_parts, addr, term_epoch, snap_lsn) in snapshot_targets {
            let _ = self.stream_full_snapshot_to_replica(
                state,
                SnapshotSyncSpec {
                    ns_id,
                    partition_id: part,
                    total_partitions: total_parts,
                    replica_peer_addr: &addr,
                    term_epoch,
                    snapshot_lsn: snap_lsn,
                },
            );
        }
    }

    fn broadcast_fence(&self, ns_id: u32, partition_id: u16) {
        let gkey = durable_group_key(ns_id, partition_id);
        let targets = {
            let Ok(g) = self.inner.lock() else {
                return;
            };
            let Some(dg) = g.meta.durable_groups.get(&gkey) else {
                return;
            };
            g.meta
                .nodes
                .values()
                .filter(|n| n.node_id != self.node_id && n.alive)
                .map(|n| {
                    (
                        n.peer_addr.clone(),
                        PeerWireMsg::ReplFence {
                            ns_id,
                            partition_id,
                            new_epoch: dg.term_epoch,
                            new_primary_node_id: self.node_id,
                        },
                    )
                })
                .collect::<Vec<_>>()
        };
        for (addr, msg) in targets {
            self.pool.send(&addr, &msg);
        }
    }

    pub fn stream_full_snapshot_to_replica(
        &self,
        state: &ServerState,
        spec: SnapshotSyncSpec<'_>,
    ) -> Result<()> {
        let chunk_cfg = BackupChunkConfig {
            chunk_size_bytes: (state.config.backup.chunk_size_kb as usize).saturating_mul(1024),
            chunk_timeout_ms: state.config.backup.chunk_timeout_ms,
            zstd_level: DEFAULT_ZSTD_LEVEL,
        };
        let mut all_items = Vec::new();
        for shard in &state.shards {
            let sr = shard.call(
                ShardCommand::ExportSnapshot(Some(spec.ns_id)),
                ProbeKind::None,
            )?;
            let ShardResponse::Snapshot(items) = sr.result? else {
                continue;
            };
            for item in items {
                let belongs = match &item {
                    SnapshotItem::Namespace(_) => true,
                    SnapshotItem::Entry {
                        ns_id: nid, key, ..
                    } => {
                        spec.total_partitions <= 1
                            || (route_key_slot(*nid, key) % spec.total_partitions)
                                == spec.partition_id
                    }
                    SnapshotItem::QueueJob {
                        ns_id: nid, queue, ..
                    } => {
                        spec.total_partitions <= 1
                            || (route_queue_slot(*nid, queue.as_bytes()) % spec.total_partitions)
                                == spec.partition_id
                    }
                };
                if belongs {
                    all_items.push(item);
                }
            }
        }
        if all_items.is_empty() {
            return Ok(());
        }
        let chunks = metatron_backup::build_core_chunks(0, &all_items, &chunk_cfg)?;
        let total = chunks.len();
        for (idx, c) in chunks.into_iter().enumerate() {
            let msg = PeerWireMsg::ReplSnapshot {
                ns_id: spec.ns_id.0,
                partition_id: spec.partition_id,
                term_epoch: spec.term_epoch,
                shard_id: CONTROL_LANE,
                snapshot_lsn: spec.snapshot_lsn,
                chunk_seq: c.chunk_seq,
                is_last: idx + 1 == total,
                raw_len: c.raw_len,
                crc32c: c.crc32c,
                compressed: c.compressed,
            };
            self.pool.send(spec.replica_peer_addr, &msg);
        }
        Ok(())
    }
}

pub struct SnapshotSyncSpec<'a> {
    pub ns_id: NsId,
    pub partition_id: u16,
    pub total_partitions: u16,
    pub replica_peer_addr: &'a str,
    pub term_epoch: u64,
    pub snapshot_lsn: u64,
}

fn handle_peer_stream(
    mut stream: TcpStream,
    coord: Arc<ClusterCoordinator>,
    state: Arc<ServerState>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut len_buf = [0u8; 4];
    while !stop_flag.load(Ordering::Acquire) {
        match stream.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_PEER_FRAME_LEN {
            break;
        }
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).is_err() {
            break;
        }
        if let Ok(msg) = serde_json::from_slice::<PeerWireMsg>(&payload) {
            coord.handle_peer_msg(&state, msg);
        }
    }
}
