use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;

use metatron_core::{CLUSTER_SLOTS, NamespaceMode, NamespaceSpec, NsId, PermMask, ReplicationMode};

use crate::{
    ClusterMetadataState, MetaCommand, PersistedRaftState, RaftAction, RaftConfig, RaftMsg,
    RaftNode, RaftRole, load_raft_state, save_raft_state,
};

struct SimCluster {
    nodes: BTreeMap<u32, RaftNode>,
    states: BTreeMap<u32, ClusterMetadataState>,
    inbox: VecDeque<(u32, u32, RaftMsg)>,
    partitioned: BTreeSet<u32>,
}

impl SimCluster {
    fn new(ids: &[u32]) -> Self {
        let mut nodes = BTreeMap::new();
        let mut states = BTreeMap::new();
        for &id in ids {
            let peers: Vec<u32> = ids.iter().copied().filter(|&p| p != id).collect();
            nodes.insert(
                id,
                RaftNode::new(RaftConfig {
                    node_id: id,
                    peers,
                    election_timeout_min_ms: 150,
                    election_timeout_max_ms: 300,
                    heartbeat_interval_ms: 40,
                }),
            );
            states.insert(id, ClusterMetadataState::new());
        }
        Self {
            nodes,
            states,
            inbox: VecDeque::new(),
            partitioned: BTreeSet::new(),
        }
    }

    fn process_actions(&mut self, from: u32, actions: Vec<RaftAction>) {
        for act in actions {
            match act {
                RaftAction::Send { to, msg } => {
                    if !self.partitioned.contains(&from) && !self.partitioned.contains(&to) {
                        self.inbox.push_back((from, to, msg));
                    }
                }
                RaftAction::Apply { entry } => {
                    self.states
                        .get_mut(&from)
                        .unwrap()
                        .apply(&entry.command)
                        .unwrap();
                }
                RaftAction::InstallSnapshot { snapshot } => {
                    let st: ClusterMetadataState = serde_json::from_slice(&snapshot.data).unwrap();
                    self.states.insert(from, st);
                }
                RaftAction::BecameLeader { .. } | RaftAction::Persist => {}
            }
        }
    }

    fn tick_all(&mut self, ms: u64) {
        let ids: Vec<u32> = self.nodes.keys().copied().collect();
        for id in ids {
            let acts = self.nodes.get_mut(&id).unwrap().tick(ms);
            self.process_actions(id, acts);
        }
        self.deliver_all();
    }

    fn deliver_all(&mut self) {
        while let Some((_from, to, msg)) = self.inbox.pop_front() {
            if self.partitioned.contains(&to) {
                continue;
            }
            if let Some(node) = self.nodes.get_mut(&to) {
                let acts = node.step(msg);
                self.process_actions(to, acts);
            }
        }
    }

    fn leader(&self) -> Option<u32> {
        self.nodes
            .values()
            .find(|n| n.role() == RaftRole::Leader && !self.partitioned.contains(&n.node_id()))
            .map(RaftNode::node_id)
    }

    fn elect_leader(&mut self) -> u32 {
        for _ in 0..40 {
            self.tick_all(25);
            if let Some(l) = self.leader() {
                return l;
            }
        }
        panic!("failed to elect raft leader");
    }

    fn propose(&mut self, cmd: MetaCommand) -> u64 {
        let leader = self.leader().expect("no active leader");
        let (idx, acts) = self.nodes.get_mut(&leader).unwrap().propose(cmd).unwrap();
        self.process_actions(leader, acts);
        self.deliver_all();
        self.tick_all(50);
        idx
    }
}

#[test]
fn three_node_election_centralized_rbac_and_failover() {
    let mut c = SimCluster::new(&[1, 2, 3]);
    let l1 = c.elect_leader();

    for id in [1u32, 2, 3] {
        c.propose(MetaCommand::RegisterNode {
            node_id: id,
            client_addr: format!("10.0.0.{id}:7432"),
            peer_addr: format!("10.0.0.{id}:7532"),
            core_count: 4,
            now_ms: 1_000,
        });
    }

    c.propose(MetaCommand::CreateNamespace {
        spec: NamespaceSpec {
            ns_id: NsId(1),
            name: "cache".into(),
            mode: NamespaceMode::Ephemeral,
            ram_limit_bytes: 256 * 1024 * 1024,
            default_ttl_ms: 300_000,
        },
        replication_mode: ReplicationMode::SemiSync,
        replication_factor: 3,
        durable_partitions: 4,
    });

    c.propose(MetaCommand::CreateNamespace {
        spec: NamespaceSpec {
            ns_id: NsId(2),
            name: "queues".into(),
            mode: NamespaceMode::Durable,
            ram_limit_bytes: 128 * 1024 * 1024,
            default_ttl_ms: 600_000,
        },
        replication_mode: ReplicationMode::SemiSync,
        replication_factor: 3,
        durable_partitions: 3,
    });

    c.propose(MetaCommand::UpsertUserGrant {
        username: "app".into(),
        password_salt: Some(vec![1, 2, 3, 4]),
        password_hash: Some(vec![9, 8, 7, 6]),
        ns_id: 1,
        perms: PermMask::READ.union(PermMask::WRITE),
    });

    for id in [1u32, 2, 3] {
        let st = &c.states[&id];
        assert_eq!(st.slot_owners.len(), CLUSTER_SLOTS);
        assert!(st.slot_owners.iter().all(|&o| matches!(o, 1..=3)));
        assert_eq!(st.namespaces[&1].replication_mode, ReplicationMode::None);
        assert_eq!(st.namespaces[&1].replication_factor, 1);
        assert_eq!(st.namespaces[&1].durable_partitions, 1);
        assert!(st.durable_group(1, 0).is_none());
        assert_eq!(
            st.namespaces[&2].replication_mode,
            ReplicationMode::SemiSync
        );
        assert_eq!(st.namespaces[&2].replication_factor, 3);
        assert_eq!(st.namespaces[&2].durable_partitions, 3);
        let primaries: Vec<u32> = (0..3)
            .map(|p| st.durable_group(2, p).unwrap().primary_node)
            .collect();
        assert_eq!(primaries.iter().copied().collect::<BTreeSet<_>>().len(), 3);
        assert_eq!(
            st.users["app"].grants[&1],
            PermMask::READ.union(PermMask::WRITE)
        );
    }

    let primary_ns2 = c.states[&1].durable_group(2, 0).unwrap().primary_node;
    let replica_high = c.states[&1].durable_group(2, 0).unwrap().replica_nodes[0];
    c.propose(MetaCommand::ReportReplicaLsn {
        ns_id: 2,
        partition_id: 0,
        node_id: replica_high,
        applied_lsn: 500,
    });

    c.partitioned.insert(l1);
    let l2 = c.elect_leader();
    assert_ne!(l2, l1);

    c.propose(MetaCommand::MarkNodeAlive {
        node_id: primary_ns2,
        alive: false,
        now_ms: 5_000,
    });

    let promoted = c.states[&l2].durable_group(2, 0).unwrap();
    assert_eq!(promoted.primary_node, replica_high);
    assert_eq!(promoted.term_epoch, 2);
    assert!(c.states[&l2].slot_owners.iter().all(|&o| o != primary_ns2));

    c.partitioned.clear();
    c.tick_all(60);
    assert_eq!(c.states[&l1], c.states[&l2]);
}

#[test]
fn snapshot_compaction_install_and_persistence() {
    let mut c = SimCluster::new(&[1, 2, 3]);
    let leader = c.elect_leader();
    let follower = [1u32, 2, 3].into_iter().find(|&id| id != leader).unwrap();

    c.partitioned.insert(follower);
    for i in 1..=10u32 {
        c.propose(MetaCommand::UpsertUserGrant {
            username: format!("u{i}"),
            password_salt: Some(vec![i as u8; 8]),
            password_hash: Some(vec![(i as u8).wrapping_mul(3); 16]),
            ns_id: 0,
            perms: PermMask::READ,
        });
    }

    let snap_bytes = serde_json::to_vec(&c.states[&leader]).unwrap();
    let last_applied = c.nodes[&leader].last_applied();
    c.nodes
        .get_mut(&leader)
        .unwrap()
        .compact_log(last_applied, snap_bytes)
        .unwrap();

    c.partitioned.clear();
    c.tick_all(60);
    let active_leader = c.elect_leader();
    assert_ne!(active_leader, follower);
    c.tick_all(60);
    assert_eq!(c.states[&follower], c.states[&active_leader]);

    let dir = std::env::temp_dir().join(format!("metatron-raft-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("raft_state.bin");
    let leader_node = &c.nodes[&leader];
    let persisted = PersistedRaftState {
        current_term: leader_node.current_term(),
        voted_for: leader_node.voted_for(),
        log: leader_node.log_entries().to_vec(),
        snapshot: leader_node.snapshot().cloned(),
    };
    save_raft_state(&path, &persisted).unwrap();
    let loaded = load_raft_state(&path).unwrap().unwrap();
    assert_eq!(loaded, persisted);
    let _ = fs::remove_dir_all(&dir);
}
