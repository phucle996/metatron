use std::collections::BTreeMap;
use std::thread;
use std::time::Duration;

use crate::client::MetatronClient;
use crate::error::{Error, Result};
use crate::payload::{
    BitMaskReq, BitMaskResp, ClusterSlotsResp, LeaseResp, QAckReq, QAckResp, QDlqItem, QEnqueueReq,
    QEnqueueResp, QLeaseJobResp, QStatsResp, RateLimitResp, SetReq,
};
use crate::wire::{BitOpKind, CLUSTER_SLOTS, route_key_slot};

type MGetGroups = BTreeMap<(String, bool), Vec<(usize, Vec<u8>)>>;

const MAX_REDIRECT_ATTEMPTS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadPreference {
    #[default]
    PrimaryOnly,
    PreferReplica,
}

#[derive(Debug, Clone)]
struct DurableRouteEntry {
    primary_node: u32,
    replica_nodes: Vec<u32>,
}

pub struct MetatronClusterClient {
    seeds: Vec<String>,
    ns_id: u32,
    username: String,
    password: String,
    read_pref: ReadPreference,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    crc32c: bool,
    topology_epoch: u64,
    slot_owners: Vec<u32>,
    node_addrs: BTreeMap<u32, String>,
    node_alive: BTreeMap<u32, bool>,
    durable_partitions: BTreeMap<u32, u16>,
    durable_routes: BTreeMap<(u32, u16), DurableRouteEntry>,
    conns: BTreeMap<String, MetatronClient>,
    replica_rr: usize,
}

impl MetatronClusterClient {
    pub fn connect(seeds: &[&str], ns_id: u32, username: &str, password: &str) -> Result<Self> {
        if seeds.is_empty() {
            return Err(Error::InvalidArgument(
                "cluster seeds list must not be empty".into(),
            ));
        }
        let mut client = Self {
            seeds: seeds.iter().map(|s| (*s).to_owned()).collect(),
            ns_id,
            username: username.to_owned(),
            password: password.to_owned(),
            read_pref: ReadPreference::PrimaryOnly,
            read_timeout: None,
            write_timeout: None,
            crc32c: true,
            topology_epoch: 0,
            slot_owners: vec![0u32; CLUSTER_SLOTS],
            node_addrs: BTreeMap::new(),
            node_alive: BTreeMap::new(),
            durable_partitions: BTreeMap::new(),
            durable_routes: BTreeMap::new(),
            conns: BTreeMap::new(),
            replica_rr: 0,
        };
        client.refresh_slots()?;
        Ok(client)
    }

    pub fn set_read_preference(&mut self, pref: ReadPreference) {
        self.read_pref = pref;
    }

    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
        for c in self.conns.values() {
            let _ = c.set_read_timeout(timeout);
        }
    }

    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.write_timeout = timeout;
        for c in self.conns.values() {
            let _ = c.set_write_timeout(timeout);
        }
    }

    pub fn set_crc32c(&mut self, enabled: bool) {
        self.crc32c = enabled;
        for c in self.conns.values_mut() {
            c.set_crc32c(enabled);
        }
    }

    pub fn topology_epoch(&self) -> u64 {
        self.topology_epoch
    }

    pub fn node_count(&self) -> usize {
        self.node_addrs.len()
    }

    pub fn refresh_slots(&mut self) -> Result<ClusterSlotsResp> {
        let mut candidates: Vec<String> = self
            .node_addrs
            .iter()
            .filter(|(nid, _)| self.node_alive.get(nid).copied().unwrap_or(true))
            .map(|(_, addr)| addr.clone())
            .collect();
        for seed in &self.seeds {
            if !candidates.contains(seed) {
                candidates.push(seed.clone());
            }
        }

        let mut last_err = None;
        for addr in candidates {
            match self.get_or_connect(&addr).and_then(|c| c.cluster_slots()) {
                Ok(resp) => {
                    self.apply_slots(&resp);
                    return Ok(resp);
                }
                Err(err) => {
                    self.conns.remove(&addr);
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| Error::Busy("no cluster nodes reachable".into())))
    }

    fn apply_slots(&mut self, resp: &ClusterSlotsResp) {
        self.topology_epoch = resp.topology_epoch;
        if resp.slot_owners.len() == CLUSTER_SLOTS {
            self.slot_owners = resp.slot_owners.clone();
        }
        self.node_addrs.clear();
        self.node_alive.clear();
        for n in &resp.nodes {
            self.node_addrs.insert(n.node_id, n.client_addr.clone());
            self.node_alive.insert(n.node_id, n.alive);
            if !n.alive {
                self.conns.remove(&n.client_addr);
            }
        }
        self.durable_partitions.clear();
        self.durable_routes.clear();
        for r in &resp.durable_routes {
            self.durable_partitions
                .insert(r.ns_id, r.total_partitions.max(1));
            self.durable_routes.insert(
                (r.ns_id, r.partition_id),
                DurableRouteEntry {
                    primary_node: r.primary_node,
                    replica_nodes: r.replica_nodes.clone(),
                },
            );
        }
    }

    fn get_or_connect(&mut self, addr: &str) -> Result<&mut MetatronClient> {
        if !self.conns.contains_key(addr) {
            let mut c = MetatronClient::connect(addr)?;
            if let Some(t) = self.read_timeout {
                let _ = c.set_read_timeout(Some(t));
            }
            if let Some(t) = self.write_timeout {
                let _ = c.set_write_timeout(Some(t));
            }
            c.set_crc32c(self.crc32c);
            c.auth(self.ns_id, &self.username, &self.password)?;
            self.conns.insert(addr.to_owned(), c);
        }
        self.conns
            .get_mut(addr)
            .ok_or_else(|| Error::Busy(format!("connection missing for {addr}")))
    }

    fn resolve_target(&mut self, key: &[u8], is_write: bool) -> Result<(String, bool)> {
        let slot = route_key_slot(self.ns_id, key);
        if let Some(&total_parts) = self.durable_partitions.get(&self.ns_id) {
            let part = if total_parts <= 1 {
                0
            } else {
                slot % total_parts
            };
            if let Some(route) = self.durable_routes.get(&(self.ns_id, part)) {
                if !is_write && self.read_pref == ReadPreference::PreferReplica {
                    let alive_reps: Vec<u32> = route
                        .replica_nodes
                        .iter()
                        .copied()
                        .filter(|id| self.node_alive.get(id).copied().unwrap_or(false))
                        .collect();
                    if !alive_reps.is_empty() {
                        let pick = alive_reps[self.replica_rr % alive_reps.len()];
                        self.replica_rr = self.replica_rr.wrapping_add(1);
                        if let Some(addr) = self.node_addrs.get(&pick) {
                            return Ok((addr.clone(), true));
                        }
                    }
                }
                if let Some(addr) = self.node_addrs.get(&route.primary_node) {
                    return Ok((addr.clone(), false));
                }
            }
        }

        if let Some(&owner_id) = self.slot_owners.get(slot as usize)
            && owner_id != 0
            && let Some(addr) = self.node_addrs.get(&owner_id)
        {
            return Ok((addr.clone(), false));
        }

        self.seeds
            .first()
            .cloned()
            .map(|a| (a, false))
            .ok_or_else(|| Error::Busy("no cluster route available".into()))
    }

    fn exec_routed<T, F>(&mut self, key: &[u8], is_write: bool, mut op: F) -> Result<T>
    where
        F: FnMut(&mut MetatronClient) -> Result<T>,
    {
        let mut override_target: Option<(String, bool)> = None;
        let mut last_err = None;

        for attempt in 0..MAX_REDIRECT_ATTEMPTS {
            let (addr, use_replica_flag) = match override_target.take() {
                Some(pair) => pair,
                None => self.resolve_target(key, is_write)?,
            };

            let res = match self.get_or_connect(&addr) {
                Ok(conn) => {
                    conn.set_read_replica(use_replica_flag);
                    let r = op(conn);
                    conn.set_read_replica(false);
                    r
                }
                Err(e) => Err(e),
            };

            match res {
                Ok(val) => return Ok(val),
                Err(Error::Moved(msg)) => {
                    if let Some((epoch, _slot, target)) = parse_moved_hint(&msg) {
                        if epoch > self.topology_epoch {
                            let _ = self.refresh_slots();
                        }
                        if !target.is_empty() {
                            override_target = Some((target, false));
                        }
                    } else {
                        let _ = self.refresh_slots();
                    }
                    last_err = Some(Error::Moved(msg));
                }
                Err(Error::NotLeader(msg)) => {
                    let hint = parse_not_leader_hint(&msg);
                    let _ = self.refresh_slots();
                    if let Some(target) = hint {
                        override_target = Some((target, false));
                    }
                    last_err = Some(Error::NotLeader(msg));
                }
                Err(Error::Io(io_err)) => {
                    self.conns.remove(&addr);
                    if attempt + 1 < MAX_REDIRECT_ATTEMPTS {
                        thread::sleep(Duration::from_millis(60 * (attempt as u64 + 1)));
                        let _ = self.refresh_slots();
                    }
                    last_err = Some(Error::Io(io_err));
                }
                Err(other) => return Err(other),
            }
        }

        Err(last_err.unwrap_or_else(|| Error::Busy("cluster redirect attempts exhausted".into())))
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.exec_routed(key, false, |c| c.get(key))
    }

    pub fn set(&mut self, key: &[u8], value: &[u8], ttl_ms: u64, pinned: bool) -> Result<bool> {
        self.exec_routed(key, true, |c| c.set(key, value, ttl_ms, pinned))
    }

    pub fn del(&mut self, key: &[u8]) -> Result<bool> {
        self.exec_routed(key, true, |c| c.del(key))
    }

    pub fn cas(
        &mut self,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: &[u8],
        ttl_ms: u64,
    ) -> Result<bool> {
        self.exec_routed(key, true, |c| c.cas(key, expected, new_value, ttl_ms))
    }

    pub fn incr(&mut self, key: &[u8], delta: i64, ttl_ms: u64) -> Result<i64> {
        self.exec_routed(key, true, |c| c.incr(key, delta, ttl_ms))
    }

    pub fn ttl(&mut self, key: &[u8]) -> Result<i64> {
        self.exec_routed(key, false, |c| c.ttl(key))
    }

    pub fn touch(&mut self, key: &[u8], ttl_ms: u64) -> Result<bool> {
        self.exec_routed(key, true, |c| c.touch(key, ttl_ms))
    }

    pub fn mget(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut grouped: MGetGroups = BTreeMap::new();
        for (idx, &k) in keys.iter().enumerate() {
            let target = self.resolve_target(k, false)?;
            grouped.entry(target).or_default().push((idx, k.to_vec()));
        }

        let mut out: Vec<Option<Vec<u8>>> = vec![None; keys.len()];
        for ((addr, use_replica), batch) in grouped {
            let key_slices: Vec<&[u8]> = batch.iter().map(|(_, k)| k.as_slice()).collect();
            let batch_res = match self.get_or_connect(&addr) {
                Ok(conn) => {
                    conn.set_read_replica(use_replica);
                    let r = conn.mget(&key_slices);
                    conn.set_read_replica(false);
                    r
                }
                Err(e) => Err(e),
            };
            match batch_res {
                Ok(vals) => {
                    for ((orig_idx, _), val) in batch.into_iter().zip(vals) {
                        out[orig_idx] = val;
                    }
                }
                Err(_) => {
                    let _ = self.refresh_slots();
                    for (orig_idx, k) in batch {
                        out[orig_idx] = self.get(&k)?;
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn mset(&mut self, items: &[SetReq]) -> Result<bool> {
        if items.is_empty() {
            return Ok(true);
        }
        let mut grouped: BTreeMap<String, Vec<SetReq>> = BTreeMap::new();
        for item in items {
            let (addr, _) = self.resolve_target(&item.key, true)?;
            grouped.entry(addr).or_default().push(item.clone());
        }
        for (addr, batch) in grouped {
            let batch_res = self.get_or_connect(&addr).and_then(|c| c.mset(&batch));
            if batch_res.is_err() {
                let _ = self.refresh_slots();
                for item in batch {
                    self.set(&item.key, &item.value, item.ttl_ms, item.pinned)?;
                }
            }
        }
        Ok(true)
    }

    pub fn rate_limit(
        &mut self,
        key: &[u8],
        limit: u32,
        window_ms: u64,
        cost: u32,
    ) -> Result<RateLimitResp> {
        self.exec_routed(key, true, |c| c.rate_limit(key, limit, window_ms, cost))
    }

    pub fn lease_acquire(&mut self, key: &[u8], owner: &[u8], ttl_ms: u64) -> Result<LeaseResp> {
        self.exec_routed(key, true, |c| c.lease_acquire(key, owner, ttl_ms))
    }

    pub fn lease_renew(
        &mut self,
        key: &[u8],
        owner: &[u8],
        fencing_token: u64,
        ttl_ms: u64,
    ) -> Result<LeaseResp> {
        self.exec_routed(key, true, |c| {
            c.lease_renew(key, owner, fencing_token, ttl_ms)
        })
    }

    pub fn lease_release(&mut self, key: &[u8], owner: &[u8], fencing_token: u64) -> Result<bool> {
        self.exec_routed(key, true, |c| c.lease_release(key, owner, fencing_token))
    }

    pub fn hget(&mut self, key: &[u8], field: &[u8]) -> Result<Option<Vec<u8>>> {
        self.exec_routed(key, false, |c| c.hget(key, field))
    }

    pub fn hset(&mut self, key: &[u8], field: &[u8], value: &[u8], ttl_ms: u64) -> Result<bool> {
        self.exec_routed(key, true, |c| c.hset(key, field, value, ttl_ms))
    }

    pub fn hdel(&mut self, key: &[u8], field: &[u8]) -> Result<bool> {
        self.exec_routed(key, true, |c| c.hdel(key, field))
    }

    pub fn zadd(&mut self, key: &[u8], score: f64, member: &[u8], ttl_ms: u64) -> Result<bool> {
        self.exec_routed(key, true, |c| c.zadd(key, score, member, ttl_ms))
    }

    pub fn zrange(&mut self, key: &[u8], start: i32, stop: i32) -> Result<Vec<(Vec<u8>, f64)>> {
        self.exec_routed(key, false, |c| c.zrange(key, start, stop))
    }

    pub fn zrem(&mut self, key: &[u8], member: &[u8]) -> Result<bool> {
        self.exec_routed(key, true, |c| c.zrem(key, member))
    }

    pub fn bit_set(
        &mut self,
        key: &[u8],
        bit_offset: u64,
        value: bool,
        ttl_ms: u64,
        pinned: bool,
    ) -> Result<bool> {
        self.exec_routed(key, true, |c| {
            c.bit_set(key, bit_offset, value, ttl_ms, pinned)
        })
    }

    pub fn bit_get(&mut self, key: &[u8], bit_offset: u64) -> Result<bool> {
        self.exec_routed(key, false, |c| c.bit_get(key, bit_offset))
    }

    pub fn bit_count(&mut self, key: &[u8], start_byte: i64, end_byte: i64) -> Result<u64> {
        self.exec_routed(key, false, |c| c.bit_count(key, start_byte, end_byte))
    }

    pub fn bit_pos(
        &mut self,
        key: &[u8],
        bit: bool,
        start_byte: i64,
        end_byte: i64,
    ) -> Result<Option<u64>> {
        self.exec_routed(key, false, |c| c.bit_pos(key, bit, start_byte, end_byte))
    }

    pub fn bit_mask(&mut self, req: &BitMaskReq) -> Result<BitMaskResp> {
        self.exec_routed(&req.key, true, |c| c.bit_mask(req))
    }

    pub fn bit_mask_inline(
        &mut self,
        key: &[u8],
        byte_offset: u32,
        op: BitOpKind,
        mask: &[u8],
        ttl_ms: u64,
        pinned: bool,
    ) -> Result<BitMaskResp> {
        let req = BitMaskReq {
            key: key.to_vec(),
            byte_offset,
            op,
            mask: mask.to_vec(),
            ttl_ms,
            pinned,
        };
        self.bit_mask(&req)
    }

    pub fn q_enqueue(&mut self, req: &QEnqueueReq) -> Result<QEnqueueResp> {
        self.exec_routed(req.queue.as_bytes(), true, |c| c.q_enqueue(req))
    }

    pub fn q_lease_job(&mut self, queue: &str, visibility_ms: u64) -> Result<QLeaseJobResp> {
        self.exec_routed(queue.as_bytes(), true, |c| {
            c.q_lease_job(queue, visibility_ms)
        })
    }

    pub fn q_ack(&mut self, req: &QAckReq) -> Result<QAckResp> {
        self.exec_routed(req.queue.as_bytes(), true, |c| c.q_ack(req))
    }

    pub fn q_nack(
        &mut self,
        queue: &str,
        job_id: u64,
        fencing_token: u64,
        requeue_delay_ms: u64,
    ) -> Result<bool> {
        self.exec_routed(queue.as_bytes(), true, |c| {
            c.q_nack(queue, job_id, fencing_token, requeue_delay_ms)
        })
    }

    pub fn q_dlq_peek(&mut self, queue: &str, limit: u32) -> Result<Vec<QDlqItem>> {
        self.exec_routed(queue.as_bytes(), false, |c| c.q_dlq_peek(queue, limit))
    }

    pub fn q_dlq_requeue(&mut self, queue: &str, job_id: u64) -> Result<bool> {
        self.exec_routed(queue.as_bytes(), true, |c| c.q_dlq_requeue(queue, job_id))
    }

    pub fn q_stats(&mut self, queue: &str) -> Result<QStatsResp> {
        self.exec_routed(queue.as_bytes(), false, |c| c.q_stats(queue))
    }
}

fn parse_moved_hint(msg: &str) -> Option<(u64, u16, String)> {
    let idx = msg.find("MOVED ")?;
    let rest = &msg[idx + 6..];
    let mut parts = rest.split_whitespace();
    let epoch = parts.next()?.parse::<u64>().ok()?;
    let slot = parts.next()?.parse::<u16>().ok()?;
    let target = parts.next()?.to_owned();
    Some((epoch, slot, target))
}

fn parse_not_leader_hint(msg: &str) -> Option<String> {
    let idx = msg.find("NOT_LEADER ")?;
    let rest = msg[idx + 11..].trim();
    let token = rest.split_whitespace().next()?;
    if token.contains(':') {
        Some(token.to_owned())
    } else {
        None
    }
}
