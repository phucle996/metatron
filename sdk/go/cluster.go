package metatron

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ReadPreference uint8

const (
	ReadPrimaryOnly   ReadPreference = 0
	ReadPreferReplica ReadPreference = 1
)

type durableRouteEntry struct {
	primaryNode  uint32
	replicaNodes []uint32
}

type durableRouteKey struct {
	nsID        uint32
	partitionID uint16
}

// ClusterClient is a topology-aware pure-Go client matching MetatronClusterClient:
// zero-hop slot & durable-partition routing, 301 MOVED / 307 NOT_LEADER redirects,
// PreferReplica reads, and multi-node MGet/MSet fan-out without CROSSSLOT.
type ClusterClient struct {
	mu                sync.Mutex
	seeds             []string
	nsID              uint32
	username          string
	password          string
	readPref          ReadPreference
	timeout           time.Duration
	crc32c            bool
	topologyEpoch     uint64
	slotOwners        []uint32
	nodeAddrs         map[uint32]string
	nodeAlive         map[uint32]bool
	durablePartitions map[uint32]uint16
	durableRoutes     map[durableRouteKey]durableRouteEntry
	conns             map[string]*Client
	replicaRR         int
}

func ConnectCluster(seeds []string, nsID uint32, username, password string) (*ClusterClient, error) {
	if len(seeds) == 0 {
		return nil, fmt.Errorf("metatron: cluster seeds list must not be empty")
	}
	cc := &ClusterClient{
		seeds:             append([]string(nil), seeds...),
		nsID:              nsID,
		username:          username,
		password:          password,
		crc32c:            true,
		slotOwners:        make([]uint32, ClusterSlots),
		nodeAddrs:         make(map[uint32]string),
		nodeAlive:         make(map[uint32]bool),
		durablePartitions: make(map[uint32]uint16),
		durableRoutes:     make(map[durableRouteKey]durableRouteEntry),
		conns:             make(map[string]*Client),
	}
	if _, err := cc.RefreshSlots(); err != nil {
		return nil, err
	}
	return cc, nil
}

func (cc *ClusterClient) Close() error {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	var firstErr error
	for addr, c := range cc.conns {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(cc.conns, addr)
	}
	return firstErr
}

func (cc *ClusterClient) SetReadPreference(pref ReadPreference) {
	cc.mu.Lock()
	cc.readPref = pref
	cc.mu.Unlock()
}

func (cc *ClusterClient) SetTimeout(d time.Duration) {
	cc.mu.Lock()
	cc.timeout = d
	for _, c := range cc.conns {
		c.SetTimeout(d)
	}
	cc.mu.Unlock()
}

func (cc *ClusterClient) TopologyEpoch() uint64 {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.topologyEpoch
}

func (cc *ClusterClient) RefreshSlots() (ClusterSlotsResp, error) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.refreshSlotsLocked()
}

func (cc *ClusterClient) refreshSlotsLocked() (ClusterSlotsResp, error) {
	seen := make(map[string]struct{}, len(cc.nodeAddrs)+len(cc.seeds))
	candidates := make([]string, 0, len(cc.nodeAddrs)+len(cc.seeds))
	for nid, addr := range cc.nodeAddrs {
		if alive, ok := cc.nodeAlive[nid]; !ok || alive {
			if _, dup := seen[addr]; !dup {
				seen[addr] = struct{}{}
				candidates = append(candidates, addr)
			}
		}
	}
	for _, seed := range cc.seeds {
		if _, dup := seen[seed]; !dup {
			seen[seed] = struct{}{}
			candidates = append(candidates, seed)
		}
	}
	var lastErr error
	for _, addr := range candidates {
		conn, err := cc.getOrConnectLocked(addr)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := conn.ClusterSlots()
		if err != nil {
			_ = conn.Close()
			delete(cc.conns, addr)
			lastErr = err
			continue
		}
		cc.applySlotsLocked(resp)
		return resp, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("metatron: no cluster nodes reachable")
	}
	return ClusterSlotsResp{}, lastErr
}

func (cc *ClusterClient) applySlotsLocked(resp ClusterSlotsResp) {
	cc.topologyEpoch = resp.TopologyEpoch
	if len(resp.SlotOwners) == ClusterSlots {
		copy(cc.slotOwners, resp.SlotOwners)
	}
	clear(cc.nodeAddrs)
	clear(cc.nodeAlive)
	for _, n := range resp.Nodes {
		cc.nodeAddrs[n.NodeID] = n.ClientAddr
		cc.nodeAlive[n.NodeID] = n.Alive
		if !n.Alive {
			if c, ok := cc.conns[n.ClientAddr]; ok {
				_ = c.Close()
				delete(cc.conns, n.ClientAddr)
			}
		}
	}
	clear(cc.durablePartitions)
	clear(cc.durableRoutes)
	for _, r := range resp.DurableRoutes {
		tp := r.TotalPartitions
		if tp < 1 {
			tp = 1
		}
		cc.durablePartitions[r.NsID] = tp
		cc.durableRoutes[durableRouteKey{nsID: r.NsID, partitionID: r.PartitionID}] = durableRouteEntry{
			primaryNode:  r.PrimaryNode,
			replicaNodes: append([]uint32(nil), r.ReplicaNodes...),
		}
	}
}

func (cc *ClusterClient) getOrConnectLocked(addr string) (*Client, error) {
	if c, ok := cc.conns[addr]; ok {
		return c, nil
	}
	c, err := Connect(addr, cc.nsID, cc.username, cc.password)
	if err != nil {
		return nil, err
	}
	c.SetCRC32C(cc.crc32c)
	if cc.timeout > 0 {
		c.SetTimeout(cc.timeout)
	}
	cc.conns[addr] = c
	return c, nil
}

func (cc *ClusterClient) resolveTargetLocked(key []byte, isWrite bool) (string, bool, error) {
	slot := RouteKeySlot(cc.nsID, key)
	if totalParts, ok := cc.durablePartitions[cc.nsID]; ok {
		var part uint16
		if totalParts > 1 {
			part = slot % totalParts
		}
		if route, ok := cc.durableRoutes[durableRouteKey{nsID: cc.nsID, partitionID: part}]; ok {
			if !isWrite && cc.readPref == ReadPreferReplica {
				var aliveReps []uint32
				for _, rid := range route.replicaNodes {
					if cc.nodeAlive[rid] {
						aliveReps = append(aliveReps, rid)
					}
				}
				if len(aliveReps) > 0 {
					pick := aliveReps[cc.replicaRR%len(aliveReps)]
					cc.replicaRR++
					if addr, ok := cc.nodeAddrs[pick]; ok {
						return addr, true, nil
					}
				}
			}
			if addr, ok := cc.nodeAddrs[route.primaryNode]; ok {
				return addr, false, nil
			}
		}
	}
	if int(slot) < len(cc.slotOwners) {
		if ownerID := cc.slotOwners[slot]; ownerID != 0 {
			if addr, ok := cc.nodeAddrs[ownerID]; ok {
				return addr, false, nil
			}
		}
	}
	if len(cc.seeds) > 0 {
		return cc.seeds[0], false, nil
	}
	return "", false, fmt.Errorf("metatron: no cluster route available")
}

func parseMovedHint(msg string) (epoch uint64, target string, ok bool) {
	fields := strings.Fields(msg)
	if len(fields) >= 4 && fields[0] == "MOVED" {
		ep, err := strconv.ParseUint(fields[1], 10, 64)
		if err == nil {
			return ep, fields[3], true
		}
	}
	return 0, "", false
}

func parseNotLeaderHint(msg string) (string, bool) {
	fields := strings.Fields(msg)
	if len(fields) >= 2 && fields[0] == "NOT_LEADER" {
		return fields[1], true
	}
	return "", false
}

func execRouted[T any](cc *ClusterClient, key []byte, isWrite bool, op func(*Client) (T, error)) (T, error) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	var zero T
	var overrideAddr string
	var overrideReplica bool
	var lastErr error

	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var addr string
		var useReplica bool
		var err error
		if overrideAddr != "" {
			addr, useReplica = overrideAddr, overrideReplica
			overrideAddr = ""
		} else {
			addr, useReplica, err = cc.resolveTargetLocked(key, isWrite)
			if err != nil {
				return zero, err
			}
		}

		conn, err := cc.getOrConnectLocked(addr)
		var val T
		if err == nil {
			conn.SetReadReplica(useReplica)
			val, err = op(conn)
			conn.SetReadReplica(false)
		}
		if err == nil {
			return val, nil
		}

		var apiErr *APIError
		if errors.As(err, &apiErr) {
			if apiErr.IsMoved() {
				if ep, target, ok := parseMovedHint(apiErr.Message); ok {
					if ep > cc.topologyEpoch {
						_, _ = cc.refreshSlotsLocked()
					}
					overrideAddr = target
					overrideReplica = false
				} else {
					_, _ = cc.refreshSlotsLocked()
				}
				lastErr = err
				continue
			}
			if apiErr.IsNotLeader() {
				hint, hasHint := parseNotLeaderHint(apiErr.Message)
				_, _ = cc.refreshSlotsLocked()
				if hasHint {
					overrideAddr = hint
					overrideReplica = false
				}
				lastErr = err
				continue
			}
			return zero, err
		}

		if c, ok := cc.conns[addr]; ok {
			_ = c.Close()
			delete(cc.conns, addr)
		}
		if attempt+1 < maxAttempts {
			time.Sleep(time.Duration(60*(attempt+1)) * time.Millisecond)
			_, _ = cc.refreshSlotsLocked()
		}
		lastErr = err
	}
	return zero, lastErr
}

func (cc *ClusterClient) Get(key []byte) ([]byte, bool, error) {
	type res struct {
		v  []byte
		ok bool
	}
	r, err := execRouted(cc, key, false, func(c *Client) (res, error) {
		v, ok, err := c.Get(key)
		return res{v: v, ok: ok}, err
	})
	return r.v, r.ok, err
}

func (cc *ClusterClient) Set(key, value []byte, ttlMs uint64, pinned bool) (bool, error) {
	return execRouted(cc, key, true, func(c *Client) (bool, error) {
		return c.Set(key, value, ttlMs, pinned)
	})
}

func (cc *ClusterClient) Del(key []byte) (bool, error) {
	return execRouted(cc, key, true, func(c *Client) (bool, error) {
		return c.Del(key)
	})
}

func (cc *ClusterClient) MGet(keys [][]byte) ([][]byte, error) {
	out := make([][]byte, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	type idxKey struct {
		idx int
		key []byte
	}
	groups := make(map[string][]idxKey)
	cc.mu.Lock()
	for i, k := range keys {
		addr, _, err := cc.resolveTargetLocked(k, false)
		if err != nil {
			cc.mu.Unlock()
			return nil, err
		}
		groups[addr] = append(groups[addr], idxKey{idx: i, key: k})
	}
	cc.mu.Unlock()

	for _, batch := range groups {
		subKeys := make([][]byte, len(batch))
		for i, ik := range batch {
			subKeys[i] = ik.key
		}
		vals, err := execRouted(cc, batch[0].key, false, func(c *Client) ([][]byte, error) {
			return c.MGet(subKeys)
		})
		if err != nil {
			return nil, err
		}
		for i, ik := range batch {
			if i < len(vals) {
				out[ik.idx] = vals[i]
			}
		}
	}
	return out, nil
}

func (cc *ClusterClient) RateLimit(key []byte, limit uint32, windowMs uint64, cost uint32) (RateLimitResp, error) {
	return execRouted(cc, key, true, func(c *Client) (RateLimitResp, error) {
		return c.RateLimit(key, limit, windowMs, cost)
	})
}

func (cc *ClusterClient) LeaseAcquire(key, owner []byte, ttlMs uint64) (LeaseResp, error) {
	return execRouted(cc, key, true, func(c *Client) (LeaseResp, error) {
		return c.LeaseAcquire(key, owner, ttlMs)
	})
}

func (cc *ClusterClient) LeaseRenew(key, owner []byte, fencingToken, ttlMs uint64) (LeaseResp, error) {
	return execRouted(cc, key, true, func(c *Client) (LeaseResp, error) {
		return c.LeaseRenew(key, owner, fencingToken, ttlMs)
	})
}

func (cc *ClusterClient) LeaseRelease(key, owner []byte, fencingToken uint64) (bool, error) {
	return execRouted(cc, key, true, func(c *Client) (bool, error) {
		return c.LeaseRelease(key, owner, fencingToken)
	})
}

func (cc *ClusterClient) HSet(key, field, value []byte, ttlMs uint64) (bool, error) {
	return execRouted(cc, key, true, func(c *Client) (bool, error) {
		return c.HSet(key, field, value, ttlMs)
	})
}

func (cc *ClusterClient) HGet(key, field []byte) ([]byte, bool, error) {
	type res struct {
		v  []byte
		ok bool
	}
	r, err := execRouted(cc, key, false, func(c *Client) (res, error) {
		v, ok, err := c.HGet(key, field)
		return res{v: v, ok: ok}, err
	})
	return r.v, r.ok, err
}

func (cc *ClusterClient) ZAdd(key []byte, score float64, member []byte, ttlMs uint64) (bool, error) {
	return execRouted(cc, key, true, func(c *Client) (bool, error) {
		return c.ZAdd(key, score, member, ttlMs)
	})
}

func (cc *ClusterClient) ZRange(key []byte, start, stop int32) ([]ZRangeItem, error) {
	return execRouted(cc, key, false, func(c *Client) ([]ZRangeItem, error) {
		return c.ZRange(key, start, stop)
	})
}

func (cc *ClusterClient) BitSet(key []byte, bitOffset uint64, value bool, ttlMs uint64, pinned bool) (bool, error) {
	return execRouted(cc, key, true, func(c *Client) (bool, error) {
		return c.BitSet(key, bitOffset, value, ttlMs, pinned)
	})
}

func (cc *ClusterClient) BitCount(key []byte, startByte, endByte int64) (uint64, error) {
	return execRouted(cc, key, false, func(c *Client) (uint64, error) {
		return c.BitCount(key, startByte, endByte)
	})
}

func (cc *ClusterClient) QEnqueue(req QEnqueueReq) (QEnqueueResp, error) {
	return execRouted(cc, []byte(req.Queue), true, func(c *Client) (QEnqueueResp, error) {
		return c.QEnqueue(req)
	})
}

func (cc *ClusterClient) QLeaseJob(queue string, visibilityMs uint64) (QLeaseJobResp, error) {
	return execRouted(cc, []byte(queue), true, func(c *Client) (QLeaseJobResp, error) {
		return c.QLeaseJob(queue, visibilityMs)
	})
}

func (cc *ClusterClient) QAck(req QAckReq) (QAckResp, error) {
	return execRouted(cc, []byte(req.Queue), true, func(c *Client) (QAckResp, error) {
		return c.QAck(req)
	})
}

func (cc *ClusterClient) QNack(queue string, jobID, fencingToken, requeueDelayMs uint64) (bool, error) {
	return execRouted(cc, []byte(queue), true, func(c *Client) (bool, error) {
		return c.QNack(queue, jobID, fencingToken, requeueDelayMs)
	})
}

func (cc *ClusterClient) QStats(queue string) (QStatsResp, error) {
	return execRouted(cc, []byte(queue), false, func(c *Client) (QStatsResp, error) {
		return c.QStats(queue)
	})
}
