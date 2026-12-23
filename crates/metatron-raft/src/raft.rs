use std::collections::{BTreeMap, BTreeSet};

use metatron_core::{MetatronError, Result};
use serde::{Deserialize, Serialize};

use crate::command::MetaCommand;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaftRole {
    Follower,
    Candidate,
    Leader,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub index: u64,
    pub term: u64,
    pub command: MetaCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftSnapshot {
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaftMsg {
    RequestVote {
        term: u64,
        candidate_id: u32,
        last_log_index: u64,
        last_log_term: u64,
    },
    RequestVoteResp {
        term: u64,
        from: u32,
        vote_granted: bool,
    },
    AppendEntries {
        term: u64,
        leader_id: u32,
        prev_log_index: u64,
        prev_log_term: u64,
        entries: Vec<LogEntry>,
        leader_commit: u64,
    },
    AppendEntriesResp {
        term: u64,
        from: u32,
        success: bool,
        match_index: u64,
    },
    InstallSnapshot {
        term: u64,
        leader_id: u32,
        snapshot: RaftSnapshot,
    },
    InstallSnapshotResp {
        term: u64,
        from: u32,
        applied_index: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaftAction {
    Send { to: u32, msg: RaftMsg },
    Apply { entry: LogEntry },
    InstallSnapshot { snapshot: RaftSnapshot },
    BecameLeader { term: u64 },
    Persist,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftConfig {
    pub node_id: u32,
    pub peers: Vec<u32>,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub heartbeat_interval_ms: u64,
}

impl RaftConfig {
    pub fn single_node(node_id: u32) -> Self {
        Self {
            node_id,
            peers: Vec::new(),
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            heartbeat_interval_ms: 50,
        }
    }
}

pub struct RaftNode {
    cfg: RaftConfig,
    role: RaftRole,
    current_term: u64,
    voted_for: Option<u32>,
    leader_id: Option<u32>,
    log: Vec<LogEntry>,
    snapshot: Option<RaftSnapshot>,
    commit_index: u64,
    last_applied: u64,
    votes_received: BTreeSet<u32>,
    next_index: BTreeMap<u32, u64>,
    match_index: BTreeMap<u32, u64>,
    election_elapsed_ms: u64,
    election_timeout_ms: u64,
    heartbeat_elapsed_ms: u64,
    rng_state: u64,
}

impl RaftNode {
    pub fn new(cfg: RaftConfig) -> Self {
        let mut rng_state = (cfg.node_id as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(0xD1B5_4A32_D192_ED03);
        if rng_state == 0 {
            rng_state = 1;
        }
        let mut node = Self {
            cfg,
            role: RaftRole::Follower,
            current_term: 0,
            voted_for: None,
            leader_id: None,
            log: Vec::new(),
            snapshot: None,
            commit_index: 0,
            last_applied: 0,
            votes_received: BTreeSet::new(),
            next_index: BTreeMap::new(),
            match_index: BTreeMap::new(),
            election_elapsed_ms: 0,
            election_timeout_ms: 150,
            heartbeat_elapsed_ms: 0,
            rng_state,
        };
        node.reset_election_timeout();
        node
    }

    pub fn restore(
        cfg: RaftConfig,
        current_term: u64,
        voted_for: Option<u32>,
        log: Vec<LogEntry>,
        snapshot: Option<RaftSnapshot>,
    ) -> Self {
        let mut node = Self::new(cfg);
        node.current_term = current_term;
        node.voted_for = voted_for;
        if let Some(ref snap) = snapshot {
            node.commit_index = snap.last_included_index;
            node.last_applied = snap.last_included_index;
        }
        node.log = log;
        node.snapshot = snapshot;
        node
    }

    #[inline]
    pub fn node_id(&self) -> u32 {
        self.cfg.node_id
    }

    #[inline]
    pub fn role(&self) -> RaftRole {
        self.role
    }

    #[inline]
    pub fn current_term(&self) -> u64 {
        self.current_term
    }

    #[inline]
    pub fn voted_for(&self) -> Option<u32> {
        self.voted_for
    }

    #[inline]
    pub fn leader_id(&self) -> Option<u32> {
        self.leader_id
    }

    #[inline]
    pub fn commit_index(&self) -> u64 {
        self.commit_index
    }

    #[inline]
    pub fn last_applied(&self) -> u64 {
        self.last_applied
    }

    #[inline]
    pub fn log_entries(&self) -> &[LogEntry] {
        &self.log
    }

    #[inline]
    pub fn snapshot(&self) -> Option<&RaftSnapshot> {
        self.snapshot.as_ref()
    }

    pub fn cluster_size(&self) -> usize {
        1 + self.cfg.peers.len()
    }

    pub fn quorum(&self) -> usize {
        (self.cluster_size() / 2) + 1
    }

    pub fn snapshot_index(&self) -> u64 {
        self.snapshot.as_ref().map_or(0, |s| s.last_included_index)
    }

    pub fn snapshot_term(&self) -> u64 {
        self.snapshot.as_ref().map_or(0, |s| s.last_included_term)
    }

    pub fn last_log_index(&self) -> u64 {
        self.log
            .last()
            .map_or_else(|| self.snapshot_index(), |e| e.index)
    }

    pub fn last_log_term(&self) -> u64 {
        self.log
            .last()
            .map_or_else(|| self.snapshot_term(), |e| e.term)
    }

    fn term_at(&self, index: u64) -> Option<u64> {
        if index == 0 {
            return Some(0);
        }
        let snap_idx = self.snapshot_index();
        if index == snap_idx {
            return Some(self.snapshot_term());
        }
        if index < snap_idx {
            return None;
        }
        let offset = (index - snap_idx - 1) as usize;
        self.log.get(offset).map(|e| e.term)
    }

    fn entry_at(&self, index: u64) -> Option<&LogEntry> {
        let snap_idx = self.snapshot_index();
        if index <= snap_idx {
            return None;
        }
        let offset = (index - snap_idx - 1) as usize;
        self.log.get(offset)
    }

    pub fn tick(&mut self, delta_ms: u64) -> Vec<RaftAction> {
        let mut actions = Vec::new();
        match self.role {
            RaftRole::Leader => {
                self.heartbeat_elapsed_ms = self.heartbeat_elapsed_ms.saturating_add(delta_ms);
                if self.heartbeat_elapsed_ms >= self.cfg.heartbeat_interval_ms {
                    self.heartbeat_elapsed_ms = 0;
                    self.broadcast_append_entries(&mut actions);
                }
            }
            RaftRole::Follower | RaftRole::Candidate => {
                self.election_elapsed_ms = self.election_elapsed_ms.saturating_add(delta_ms);
                if self.election_elapsed_ms >= self.election_timeout_ms {
                    self.start_election(&mut actions);
                }
            }
        }
        actions
    }

    pub fn propose(&mut self, command: MetaCommand) -> Result<(u64, Vec<RaftAction>)> {
        if self.role != RaftRole::Leader {
            return Err(MetatronError::NotLeader {
                leader_hint: self.leader_id.map(|id| format!("node:{id}")),
            });
        }
        let index = self.last_log_index() + 1;
        let entry = LogEntry {
            index,
            term: self.current_term,
            command,
        };
        self.log.push(entry);
        let mut actions = vec![RaftAction::Persist];
        if self.cfg.peers.is_empty() {
            self.commit_index = index;
            self.drain_committed(&mut actions);
        } else {
            self.broadcast_append_entries(&mut actions);
        }
        Ok((index, actions))
    }

    pub fn compact_log(&mut self, up_to_index: u64, snapshot_data: Vec<u8>) -> Result<()> {
        if up_to_index <= self.snapshot_index() || up_to_index > self.last_applied {
            return Ok(());
        }
        let Some(term) = self.term_at(up_to_index) else {
            return Err(MetatronError::InvalidArgument(format!(
                "cannot compact missing log index {up_to_index}"
            )));
        };
        let drop_count = (up_to_index - self.snapshot_index()) as usize;
        if drop_count <= self.log.len() {
            self.log.drain(..drop_count);
        } else {
            self.log.clear();
        }
        self.snapshot = Some(RaftSnapshot {
            last_included_index: up_to_index,
            last_included_term: term,
            data: snapshot_data,
        });
        Ok(())
    }

    pub fn step(&mut self, msg: RaftMsg) -> Vec<RaftAction> {
        let mut actions = Vec::new();
        match msg {
            RaftMsg::RequestVote {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
                let mut persisted = false;
                if term > self.current_term {
                    self.become_follower(term, None);
                    persisted = true;
                }
                let can_vote = term == self.current_term
                    && (self.voted_for.is_none() || self.voted_for == Some(candidate_id))
                    && self.is_candidate_up_to_date(last_log_term, last_log_index);
                if can_vote {
                    self.voted_for = Some(candidate_id);
                    self.election_elapsed_ms = 0;
                    persisted = true;
                }
                if persisted {
                    actions.push(RaftAction::Persist);
                }
                actions.push(RaftAction::Send {
                    to: candidate_id,
                    msg: RaftMsg::RequestVoteResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        vote_granted: can_vote,
                    },
                });
            }
            RaftMsg::RequestVoteResp {
                term,
                from,
                vote_granted,
            } => {
                if term > self.current_term {
                    self.become_follower(term, None);
                    actions.push(RaftAction::Persist);
                    return actions;
                }
                if self.role == RaftRole::Candidate && term == self.current_term && vote_granted {
                    self.votes_received.insert(from);
                    if self.votes_received.len() >= self.quorum() {
                        self.become_leader(&mut actions);
                    }
                }
            }
            RaftMsg::AppendEntries {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            } => {
                if term < self.current_term {
                    actions.push(RaftAction::Send {
                        to: leader_id,
                        msg: RaftMsg::AppendEntriesResp {
                            term: self.current_term,
                            from: self.cfg.node_id,
                            success: false,
                            match_index: 0,
                        },
                    });
                    return actions;
                }
                let mut persisted = false;
                if term > self.current_term || self.role != RaftRole::Follower {
                    self.become_follower(term, Some(leader_id));
                    persisted = true;
                } else {
                    self.leader_id = Some(leader_id);
                    self.election_elapsed_ms = 0;
                }

                let prev_ok = match self.term_at(prev_log_index) {
                    Some(t) => t == prev_log_term,
                    None => false,
                };
                if !prev_ok {
                    if persisted {
                        actions.push(RaftAction::Persist);
                    }
                    actions.push(RaftAction::Send {
                        to: leader_id,
                        msg: RaftMsg::AppendEntriesResp {
                            term: self.current_term,
                            from: self.cfg.node_id,
                            success: false,
                            match_index: self.last_log_index(),
                        },
                    });
                    return actions;
                }

                for entry in entries {
                    if entry.index <= self.snapshot_index() {
                        continue;
                    }
                    if let Some(existing_term) = self.term_at(entry.index) {
                        if existing_term != entry.term {
                            let keep = (entry.index - self.snapshot_index() - 1) as usize;
                            self.log.truncate(keep);
                            self.log.push(entry);
                            persisted = true;
                        }
                    } else {
                        self.log.push(entry);
                        persisted = true;
                    }
                }

                if leader_commit > self.commit_index {
                    self.commit_index = leader_commit.min(self.last_log_index());
                    self.drain_committed(&mut actions);
                }

                if persisted {
                    actions.push(RaftAction::Persist);
                }
                actions.push(RaftAction::Send {
                    to: leader_id,
                    msg: RaftMsg::AppendEntriesResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        success: true,
                        match_index: self.last_log_index(),
                    },
                });
            }
            RaftMsg::AppendEntriesResp {
                term,
                from,
                success,
                match_index,
            } => {
                if term > self.current_term {
                    self.become_follower(term, None);
                    actions.push(RaftAction::Persist);
                    return actions;
                }
                if self.role != RaftRole::Leader || term != self.current_term {
                    return actions;
                }
                if success {
                    let cur_match = self.match_index.entry(from).or_insert(0);
                    if match_index > *cur_match {
                        *cur_match = match_index;
                    }
                    self.next_index.insert(from, (*cur_match) + 1);
                    self.advance_leader_commit(&mut actions);
                } else {
                    let next = self.next_index.entry(from).or_insert(1);
                    let target = match_index.saturating_add(1).max(1);
                    if target < *next {
                        *next = target;
                    } else if *next > 1 {
                        *next -= 1;
                    }
                    self.send_replication_to(from, &mut actions);
                }
            }
            RaftMsg::InstallSnapshot {
                term,
                leader_id,
                snapshot,
            } => {
                if term < self.current_term {
                    actions.push(RaftAction::Send {
                        to: leader_id,
                        msg: RaftMsg::InstallSnapshotResp {
                            term: self.current_term,
                            from: self.cfg.node_id,
                            applied_index: self.snapshot_index(),
                        },
                    });
                    return actions;
                }
                if term > self.current_term || self.role != RaftRole::Follower {
                    self.become_follower(term, Some(leader_id));
                } else {
                    self.leader_id = Some(leader_id);
                    self.election_elapsed_ms = 0;
                }
                if snapshot.last_included_index > self.snapshot_index() {
                    let snap_idx = snapshot.last_included_index;
                    self.log.retain(|e| e.index > snap_idx);
                    self.snapshot = Some(snapshot.clone());
                    self.commit_index = self.commit_index.max(snap_idx);
                    self.last_applied = self.last_applied.max(snap_idx);
                    actions.push(RaftAction::Persist);
                    actions.push(RaftAction::InstallSnapshot { snapshot });
                }
                actions.push(RaftAction::Send {
                    to: leader_id,
                    msg: RaftMsg::InstallSnapshotResp {
                        term: self.current_term,
                        from: self.cfg.node_id,
                        applied_index: self.snapshot_index(),
                    },
                });
            }
            RaftMsg::InstallSnapshotResp {
                term,
                from,
                applied_index,
            } => {
                if term > self.current_term {
                    self.become_follower(term, None);
                    actions.push(RaftAction::Persist);
                    return actions;
                }
                if self.role == RaftRole::Leader && term == self.current_term {
                    let cur = self.match_index.entry(from).or_insert(0);
                    if applied_index > *cur {
                        *cur = applied_index;
                    }
                    self.next_index.insert(from, (*cur) + 1);
                    self.send_replication_to(from, &mut actions);
                }
            }
        }
        actions
    }

    fn start_election(&mut self, actions: &mut Vec<RaftAction>) {
        self.current_term = self.current_term.saturating_add(1);
        self.role = RaftRole::Candidate;
        self.voted_for = Some(self.cfg.node_id);
        self.leader_id = None;
        self.votes_received.clear();
        self.votes_received.insert(self.cfg.node_id);
        self.reset_election_timeout();
        actions.push(RaftAction::Persist);

        if self.votes_received.len() >= self.quorum() {
            self.become_leader(actions);
            return;
        }

        let last_log_index = self.last_log_index();
        let last_log_term = self.last_log_term();
        let peers = self.cfg.peers.clone();
        for peer in peers {
            actions.push(RaftAction::Send {
                to: peer,
                msg: RaftMsg::RequestVote {
                    term: self.current_term,
                    candidate_id: self.cfg.node_id,
                    last_log_index,
                    last_log_term,
                },
            });
        }
    }

    fn become_follower(&mut self, term: u64, leader_id: Option<u32>) {
        self.role = RaftRole::Follower;
        if term > self.current_term {
            self.current_term = term;
            self.voted_for = None;
        }
        self.leader_id = leader_id;
        self.votes_received.clear();
        self.election_elapsed_ms = 0;
        self.reset_election_timeout();
    }

    fn become_leader(&mut self, actions: &mut Vec<RaftAction>) {
        self.role = RaftRole::Leader;
        self.leader_id = Some(self.cfg.node_id);
        self.heartbeat_elapsed_ms = 0;
        let next = self.last_log_index() + 1;
        for &peer in &self.cfg.peers {
            self.next_index.insert(peer, next);
            self.match_index.insert(peer, 0);
        }
        actions.push(RaftAction::BecameLeader {
            term: self.current_term,
        });
        self.broadcast_append_entries(actions);
    }

    fn broadcast_append_entries(&mut self, actions: &mut Vec<RaftAction>) {
        let peers = self.cfg.peers.clone();
        for peer in peers {
            self.send_replication_to(peer, actions);
        }
    }

    fn send_replication_to(&self, peer: u32, actions: &mut Vec<RaftAction>) {
        let next_idx = self.next_index.get(&peer).copied().unwrap_or(1);
        let snap_idx = self.snapshot_index();
        if next_idx <= snap_idx
            && let Some(snap) = &self.snapshot
        {
            actions.push(RaftAction::Send {
                to: peer,
                msg: RaftMsg::InstallSnapshot {
                    term: self.current_term,
                    leader_id: self.cfg.node_id,
                    snapshot: snap.clone(),
                },
            });
            return;
        }
        let prev_log_index = next_idx.saturating_sub(1);
        let prev_log_term = self.term_at(prev_log_index).unwrap_or(0);
        let start_offset = next_idx.saturating_sub(snap_idx + 1) as usize;
        let entries = if start_offset < self.log.len() {
            self.log[start_offset..].to_vec()
        } else {
            Vec::new()
        };
        actions.push(RaftAction::Send {
            to: peer,
            msg: RaftMsg::AppendEntries {
                term: self.current_term,
                leader_id: self.cfg.node_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit: self.commit_index,
            },
        });
    }

    fn advance_leader_commit(&mut self, actions: &mut Vec<RaftAction>) {
        let last = self.last_log_index();
        let quorum = self.quorum();
        for n in ((self.commit_index + 1)..=last).rev() {
            if self.term_at(n) != Some(self.current_term) {
                continue;
            }
            let mut replicated = 1usize;
            for &m in self.match_index.values() {
                if m >= n {
                    replicated += 1;
                }
            }
            if replicated >= quorum {
                self.commit_index = n;
                self.drain_committed(actions);
                break;
            }
        }
    }

    fn drain_committed(&mut self, actions: &mut Vec<RaftAction>) {
        while self.last_applied < self.commit_index {
            let next = self.last_applied + 1;
            if let Some(entry) = self.entry_at(next).cloned() {
                self.last_applied = next;
                actions.push(RaftAction::Apply { entry });
            } else {
                break;
            }
        }
    }

    fn is_candidate_up_to_date(&self, cand_last_term: u64, cand_last_index: u64) -> bool {
        let my_term = self.last_log_term();
        let my_index = self.last_log_index();
        cand_last_term > my_term || (cand_last_term == my_term && cand_last_index >= my_index)
    }

    fn reset_election_timeout(&mut self) {
        self.election_elapsed_ms = 0;
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        let span = self
            .cfg
            .election_timeout_max_ms
            .saturating_sub(self.cfg.election_timeout_min_ms)
            .max(1);
        self.election_timeout_ms = self.cfg.election_timeout_min_ms + (x % span);
    }
}
