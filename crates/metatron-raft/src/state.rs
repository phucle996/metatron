use std::collections::BTreeMap;

use metatron_core::{
    CLUSTER_SLOTS, MetatronError, NamespaceMode, NamespaceSpec, PermMask, ReplicationMode, Result,
    SYSTEM_NS_ID,
};
use serde::{Deserialize, Serialize};

use crate::command::MetaCommand;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub node_id: u32,
    pub client_addr: String,
    pub peer_addr: String,
    pub core_count: u16,
    pub alive: bool,
    pub last_heartbeat_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedUserRecord {
    pub username: String,
    pub password_salt: Vec<u8>,
    pub password_hash: Vec<u8>,
    pub grants: BTreeMap<u32, PermMask>,
}

pub const MAX_DURABLE_PARTITIONS: u16 = 64;

#[inline]
pub const fn durable_group_key(ns_id: u32, partition_id: u16) -> u64 {
    ((ns_id as u64) << 16) | (partition_id as u64)
}

fn default_one_u16() -> u16 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterNamespaceEntry {
    pub spec: NamespaceSpec,
    pub replication_mode: ReplicationMode,
    pub replication_factor: u8,
    #[serde(default = "default_one_u16")]
    pub durable_partitions: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableGroupState {
    pub ns_id: u32,
    #[serde(default)]
    pub partition_id: u16,
    pub term_epoch: u64,
    pub primary_node: u32,
    pub replica_nodes: Vec<u32>,
    pub applied_lsn: BTreeMap<u32, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterMetadataState {
    pub topology_epoch: u64,
    pub nodes: BTreeMap<u32, NodeInfo>,
    pub slot_owners: Vec<u32>,
    pub namespaces: BTreeMap<u32, ClusterNamespaceEntry>,
    pub durable_groups: BTreeMap<u64, DurableGroupState>,
    pub users: BTreeMap<String, ReplicatedUserRecord>,
}

impl Default for ClusterMetadataState {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterMetadataState {
    pub fn new() -> Self {
        Self {
            topology_epoch: 1,
            nodes: BTreeMap::new(),
            slot_owners: vec![0u32; CLUSTER_SLOTS],
            namespaces: BTreeMap::new(),
            durable_groups: BTreeMap::new(),
            users: BTreeMap::new(),
        }
    }

    pub fn alive_node_ids(&self) -> Vec<u32> {
        self.nodes
            .values()
            .filter(|n| n.alive)
            .map(|n| n.node_id)
            .collect()
    }

    pub fn slot_owner(&self, slot: u16) -> Option<u32> {
        let id = *self.slot_owners.get(slot as usize)?;
        if id == 0 { None } else { Some(id) }
    }

    pub fn owner_client_addr(&self, node_id: u32) -> Option<&str> {
        self.nodes
            .get(&node_id)
            .filter(|n| n.alive)
            .map(|n| n.client_addr.as_str())
    }

    pub fn durable_group(&self, ns_id: u32, partition_id: u16) -> Option<&DurableGroupState> {
        self.durable_groups
            .get(&durable_group_key(ns_id, partition_id))
    }

    pub fn durable_partition_for_slot(&self, ns_id: u32, slot: u16) -> u16 {
        let parts = self
            .namespaces
            .get(&ns_id)
            .map_or(1, |e| e.durable_partitions.max(1));
        if parts <= 1 { 0 } else { slot % parts }
    }

    pub fn durable_group_for_slot(&self, ns_id: u32, slot: u16) -> Option<&DurableGroupState> {
        let part = self.durable_partition_for_slot(ns_id, slot);
        self.durable_group(ns_id, part)
    }

    pub fn apply(&mut self, cmd: &MetaCommand) -> Result<()> {
        match cmd {
            MetaCommand::RegisterNode {
                node_id,
                client_addr,
                peer_addr,
                core_count,
                now_ms,
            } => {
                if *node_id == 0 {
                    return Err(MetatronError::InvalidArgument(
                        "cluster node_id must be > 0".into(),
                    ));
                }
                let is_new = !self.nodes.contains_key(node_id);
                let was_dead = self.nodes.get(node_id).is_some_and(|n| !n.alive);
                self.nodes.insert(
                    *node_id,
                    NodeInfo {
                        node_id: *node_id,
                        client_addr: client_addr.clone(),
                        peer_addr: peer_addr.clone(),
                        core_count: *core_count,
                        alive: true,
                        last_heartbeat_ms: *now_ms,
                    },
                );
                if is_new || was_dead {
                    self.rebalance_slots_minimal();
                    self.reconcile_durable_replicas();
                    self.topology_epoch = self.topology_epoch.saturating_add(1);
                }
                Ok(())
            }
            MetaCommand::MarkNodeAlive {
                node_id,
                alive,
                now_ms,
            } => {
                let Some(info) = self.nodes.get_mut(node_id) else {
                    return Err(MetatronError::NotFound(format!("unknown node {node_id}")));
                };
                let changed = info.alive != *alive;
                info.alive = *alive;
                if *alive {
                    info.last_heartbeat_ms = *now_ms;
                }
                if changed {
                    if !*alive {
                        self.reassign_dead_node_slots(*node_id);
                        self.failover_durable_groups(*node_id);
                    } else {
                        self.rebalance_slots_minimal();
                        self.reconcile_durable_replicas();
                    }
                    self.topology_epoch = self.topology_epoch.saturating_add(1);
                }
                Ok(())
            }
            MetaCommand::RemoveNode { node_id } => {
                if self.nodes.remove(node_id).is_none() {
                    return Err(MetatronError::NotFound(format!("unknown node {node_id}")));
                }
                self.reassign_dead_node_slots(*node_id);
                self.failover_durable_groups(*node_id);
                for group in self.durable_groups.values_mut() {
                    group.replica_nodes.retain(|&id| id != *node_id);
                    group.applied_lsn.remove(node_id);
                }
                self.reconcile_durable_replicas();
                self.topology_epoch = self.topology_epoch.saturating_add(1);
                Ok(())
            }
            MetaCommand::CreateNamespace {
                spec,
                replication_mode,
                replication_factor,
                durable_partitions,
            } => {
                spec.validate()?;
                let (eff_mode, eff_rf, eff_parts) = if spec.mode == NamespaceMode::Ephemeral {
                    (ReplicationMode::None, 1u8, 1u16)
                } else {
                    let rf = (*replication_factor).max(1);
                    let parts = (*durable_partitions).clamp(1, MAX_DURABLE_PARTITIONS);
                    let mode = if rf <= 1 {
                        ReplicationMode::None
                    } else if *replication_mode == ReplicationMode::None {
                        ReplicationMode::SemiSync
                    } else {
                        *replication_mode
                    };
                    (mode, rf, parts)
                };

                self.namespaces.insert(
                    spec.ns_id.0,
                    ClusterNamespaceEntry {
                        spec: spec.clone(),
                        replication_mode: eff_mode,
                        replication_factor: eff_rf,
                        durable_partitions: eff_parts,
                    },
                );

                self.durable_groups.retain(|_, g| g.ns_id != spec.ns_id.0);
                if spec.mode == NamespaceMode::Durable
                    && (eff_rf > 1 || eff_parts > 1)
                    && spec.ns_id != SYSTEM_NS_ID
                {
                    let alive = self.alive_node_ids();
                    if !alive.is_empty() {
                        let desired_replicas = (eff_rf as usize).saturating_sub(1);
                        for part in 0..eff_parts {
                            let primary_idx =
                                ((spec.ns_id.0 as usize).wrapping_add(part as usize)) % alive.len();
                            let primary = alive[primary_idx];
                            let mut replicas = Vec::with_capacity(desired_replicas);
                            for step in 1..alive.len() {
                                if replicas.len() >= desired_replicas {
                                    break;
                                }
                                replicas.push(alive[(primary_idx + step) % alive.len()]);
                            }
                            self.durable_groups.insert(
                                durable_group_key(spec.ns_id.0, part),
                                DurableGroupState {
                                    ns_id: spec.ns_id.0,
                                    partition_id: part,
                                    term_epoch: 1,
                                    primary_node: primary,
                                    replica_nodes: replicas,
                                    applied_lsn: BTreeMap::new(),
                                },
                            );
                        }
                    }
                }
                self.topology_epoch = self.topology_epoch.saturating_add(1);
                Ok(())
            }
            MetaCommand::DropNamespace { ns_id } => {
                if *ns_id == SYSTEM_NS_ID.0 {
                    return Err(MetatronError::InvalidArgument(
                        "cannot drop system namespace 0".into(),
                    ));
                }
                self.namespaces.remove(ns_id);
                self.durable_groups.retain(|_, g| g.ns_id != *ns_id);
                for u in self.users.values_mut() {
                    u.grants.remove(ns_id);
                }
                self.topology_epoch = self.topology_epoch.saturating_add(1);
                Ok(())
            }
            MetaCommand::UpsertUserGrant {
                username,
                password_salt,
                password_hash,
                ns_id,
                perms,
            } => {
                if username.is_empty() {
                    return Err(MetatronError::InvalidArgument(
                        "username must not be empty".into(),
                    ));
                }
                let entry =
                    self.users
                        .entry(username.clone())
                        .or_insert_with(|| ReplicatedUserRecord {
                            username: username.clone(),
                            password_salt: Vec::new(),
                            password_hash: Vec::new(),
                            grants: BTreeMap::new(),
                        });
                if let (Some(salt), Some(hash)) = (password_salt, password_hash) {
                    entry.password_salt = salt.clone();
                    entry.password_hash = hash.clone();
                }
                entry.grants.insert(*ns_id, *perms);
                Ok(())
            }
            MetaCommand::RevokeUserGrant { username, ns_id } => {
                if let Some(u) = self.users.get_mut(username) {
                    u.grants.remove(ns_id);
                }
                Ok(())
            }
            MetaCommand::PromoteDurablePrimary {
                ns_id,
                partition_id,
                new_primary,
                min_epoch,
            } => {
                let is_alive = self.nodes.get(new_primary).is_some_and(|n| n.alive);
                if !is_alive {
                    return Err(MetatronError::InvalidArgument(format!(
                        "cannot promote dead or unknown node {new_primary}"
                    )));
                }
                let key = durable_group_key(*ns_id, *partition_id);
                let Some(group) = self.durable_groups.get_mut(&key) else {
                    return Err(MetatronError::NotFound(format!(
                        "no durable replication group for ns {ns_id} partition {partition_id}"
                    )));
                };
                let old_primary = group.primary_node;
                if old_primary != *new_primary {
                    group.replica_nodes.retain(|&id| id != *new_primary);
                    if self.nodes.get(&old_primary).is_some_and(|n| n.alive)
                        && !group.replica_nodes.contains(&old_primary)
                    {
                        group.replica_nodes.push(old_primary);
                    }
                    group.primary_node = *new_primary;
                }
                group.term_epoch = group.term_epoch.max(*min_epoch).saturating_add(1);
                self.topology_epoch = self.topology_epoch.saturating_add(1);
                Ok(())
            }
            MetaCommand::ReportReplicaLsn {
                ns_id,
                partition_id,
                node_id,
                applied_lsn,
            } => {
                let key = durable_group_key(*ns_id, *partition_id);
                if let Some(group) = self.durable_groups.get_mut(&key) {
                    let cur = group.applied_lsn.entry(*node_id).or_insert(0);
                    if *applied_lsn > *cur {
                        *cur = *applied_lsn;
                    }
                }
                Ok(())
            }
        }
    }

    fn reassign_dead_node_slots(&mut self, dead_node: u32) {
        let alive = self.alive_node_ids();
        if alive.is_empty() {
            for owner in &mut self.slot_owners {
                if *owner == dead_node {
                    *owner = 0;
                }
            }
            return;
        }
        let mut cursor = 0usize;
        for owner in &mut self.slot_owners {
            if *owner == dead_node || *owner == 0 {
                *owner = alive[cursor % alive.len()];
                cursor += 1;
            }
        }
    }

    fn rebalance_slots_minimal(&mut self) {
        let alive = self.alive_node_ids();
        if alive.is_empty() {
            self.slot_owners.fill(0);
            return;
        }
        let n = alive.len();
        let target_min = CLUSTER_SLOTS / n;
        let target_extra = CLUSTER_SLOTS % n;

        let mut target_counts: BTreeMap<u32, usize> = BTreeMap::new();
        for (idx, &id) in alive.iter().enumerate() {
            target_counts.insert(id, target_min + usize::from(idx < target_extra));
        }

        let mut counts: BTreeMap<u32, usize> = alive.iter().map(|&id| (id, 0usize)).collect();
        for owner in &mut self.slot_owners {
            if !counts.contains_key(owner) {
                *owner = 0;
            } else {
                *counts.get_mut(owner).unwrap() += 1;
            }
        }

        for owner in &mut self.slot_owners {
            if *owner != 0 && counts[owner] > target_counts[owner] {
                *counts.get_mut(owner).unwrap() -= 1;
                *owner = 0;
            }
        }

        let mut under: Vec<u32> = Vec::new();
        for &id in &alive {
            let need = target_counts[&id].saturating_sub(counts[&id]);
            for _ in 0..need {
                under.push(id);
            }
        }
        let mut under_idx = 0usize;
        for owner in &mut self.slot_owners {
            if *owner == 0 && under_idx < under.len() {
                *owner = under[under_idx];
                under_idx += 1;
            }
        }
    }

    fn failover_durable_groups(&mut self, dead_node: u32) {
        let alive = self.alive_node_ids();
        for group in self.durable_groups.values_mut() {
            if group.primary_node != dead_node {
                continue;
            }
            let best_replica = group
                .replica_nodes
                .iter()
                .copied()
                .filter(|id| alive.contains(id))
                .max_by(|a, b| {
                    let la = group.applied_lsn.get(a).copied().unwrap_or(0);
                    let lb = group.applied_lsn.get(b).copied().unwrap_or(0);
                    la.cmp(&lb).then_with(|| b.cmp(a))
                });
            if let Some(new_primary) = best_replica {
                group.replica_nodes.retain(|&id| id != new_primary);
                group.primary_node = new_primary;
                group.term_epoch = group.term_epoch.saturating_add(1);
            }
        }
    }

    fn reconcile_durable_replicas(&mut self) {
        let alive = self.alive_node_ids();
        if alive.is_empty() {
            return;
        }
        for (&ns_id, entry) in &self.namespaces {
            let eff_parts = entry.durable_partitions.max(1);
            if entry.spec.mode != NamespaceMode::Durable
                || (entry.replication_factor <= 1 && eff_parts <= 1)
                || ns_id == SYSTEM_NS_ID.0
            {
                continue;
            }
            let desired_replicas = (entry.replication_factor as usize).saturating_sub(1);
            for part in 0..eff_parts {
                let key = durable_group_key(ns_id, part);
                if let Some(group) = self.durable_groups.get_mut(&key) {
                    let prim_pos = alive
                        .iter()
                        .position(|&id| id == group.primary_node)
                        .unwrap_or(0);
                    for step in 1..alive.len() {
                        if group.replica_nodes.len() >= desired_replicas {
                            break;
                        }
                        let cand = alive[(prim_pos + step) % alive.len()];
                        if cand != group.primary_node && !group.replica_nodes.contains(&cand) {
                            group.replica_nodes.push(cand);
                        }
                    }
                } else {
                    let primary_idx = ((ns_id as usize).wrapping_add(part as usize)) % alive.len();
                    let primary = alive[primary_idx];
                    let mut replicas = Vec::with_capacity(desired_replicas);
                    for step in 1..alive.len() {
                        if replicas.len() >= desired_replicas {
                            break;
                        }
                        replicas.push(alive[(primary_idx + step) % alive.len()]);
                    }
                    self.durable_groups.insert(
                        key,
                        DurableGroupState {
                            ns_id,
                            partition_id: part,
                            term_epoch: 1,
                            primary_node: primary,
                            replica_nodes: replicas,
                            applied_lsn: BTreeMap::new(),
                        },
                    );
                }
            }
        }
    }
}
