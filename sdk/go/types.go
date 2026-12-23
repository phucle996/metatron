package metatron

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	MTR1HeaderLen   = 32
	MTR1Version     = uint16(1)
	MTR1MaxFrameLen = 4 * 1024 * 1024
	ClusterSlots    = 1024
	SystemNsID      = uint32(0)
	FencingSeqMask  = (uint64(1) << 40) - 1
)

var MTR1Magic = [4]byte{'M', 'T', 'R', '1'}

const (
	FlagZstd              uint32 = 1 << 0
	FlagAnalyze           uint32 = 1 << 1
	FlagPerf              uint32 = 1 << 2
	FlagCRC32C            uint32 = 1 << 3
	FlagChunkMore         uint32 = 1 << 4
	FlagChunkEnd          uint32 = 1 << 5
	FlagChunkAbort        uint32 = 1 << 6
	FlagDedupCacheHit     uint32 = 1 << 7
	FlagCacheSkippedPress uint32 = 1 << 8
	FlagReadReplica       uint32 = 1 << 9
	chunkFlagsMask        uint32 = FlagChunkMore | FlagChunkEnd | FlagChunkAbort
)

type Op uint16

const (
	OpAuth Op = 0x0001
	OpPing Op = 0x0002
	OpPong Op = 0x0003
	OpOk   Op = 0x0004
	OpErr  Op = 0x0005

	OpNsCreate   Op = 0x0010
	OpNsDrop     Op = 0x0011
	OpNsList     Op = 0x0012
	OpNsStats    Op = 0x0013
	OpUserGrant  Op = 0x0018
	OpUserRevoke Op = 0x0019
	OpBackupRun  Op = 0x001C
	OpRestoreRun Op = 0x001D
	OpSlowLog    Op = 0x001E

	OpGet   Op = 0x0020
	OpSet   Op = 0x0021
	OpMGet  Op = 0x0022
	OpMSet  Op = 0x0023
	OpDel   Op = 0x0024
	OpCas   Op = 0x0025
	OpIncr  Op = 0x0026
	OpTTL   Op = 0x0027
	OpTouch Op = 0x0028

	OpRateLimit    Op = 0x0030
	OpLeaseAcquire Op = 0x0031
	OpLeaseRenew   Op = 0x0032
	OpLeaseRelease Op = 0x0033
	OpHGet         Op = 0x0034
	OpHSet         Op = 0x0035
	OpHDel         Op = 0x0036
	OpZAdd         Op = 0x0037
	OpZRange       Op = 0x0038
	OpZRem         Op = 0x0039
	OpBitSet       Op = 0x003A
	OpBitGet       Op = 0x003B
	OpBitCount     Op = 0x003C
	OpBitPos       Op = 0x003D
	OpBitMask      Op = 0x003E
	OpBitOp        Op = 0x003F

	OpQEnqueue    Op = 0x0040
	OpQLeaseJob   Op = 0x0041
	OpQAck        Op = 0x0042
	OpQNack       Op = 0x0043
	OpQDlqPeek    Op = 0x0044
	OpQDlqRequeue Op = 0x0045
	OpQStats      Op = 0x0046

	OpClusterStatus  Op = 0x0050
	OpClusterSlots   Op = 0x0051
	OpClusterJoin    Op = 0x0052
	OpClusterLeave   Op = 0x0053
	OpClusterPromote Op = 0x0054
	OpReplStatus     Op = 0x005A
)

const (
	PermNone    uint32 = 0
	PermRead    uint32 = 1 << 0
	PermWrite   uint32 = 1 << 1
	PermQueue   uint32 = 1 << 2
	PermAdmin   uint32 = 1 << 3
	PermBackup  uint32 = 1 << 4
	PermAnalyze uint32 = 1 << 5
	PermPerf    uint32 = 1 << 6
	PermAll     uint32 = 0x7F
)

type NamespaceMode uint8

const (
	NamespaceEphemeral NamespaceMode = 0
	NamespaceDurable   NamespaceMode = 1
)

type ReplicationMode uint8

const (
	ReplNone     ReplicationMode = 0
	ReplAsync    ReplicationMode = 1
	ReplSemiSync ReplicationMode = 2
)

type JobPriority uint8

const (
	PriorityHigh   JobPriority = 0
	PriorityNormal JobPriority = 1
	PriorityLow    JobPriority = 2
)

type BitOpKind uint8

const (
	BitOpAnd    BitOpKind = 0
	BitOpOr     BitOpKind = 1
	BitOpXor    BitOpKind = 2
	BitOpNot    BitOpKind = 3
	BitOpAndNot BitOpKind = 4
)

type APIError struct {
	Code    uint16
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("metatron error %d: %s", e.Code, e.Message)
}

func (e *APIError) IsMoved() bool {
	return e != nil && e.Code == 301
}

func (e *APIError) IsNotLeader() bool {
	return e != nil && e.Code == 307
}

func (e *APIError) IsFencingMismatch() bool {
	return e != nil && e.Code == 409 && strings.Contains(strings.ToLower(e.Message), "fencing")
}

func (e *APIError) IsNotFound() bool {
	return e != nil && e.Code == 404
}

func EncodeFencingToken(termEpoch, localSeq uint64) uint64 {
	return (termEpoch << 40) | (localSeq & FencingSeqMask)
}

func DecodeFencingEpoch(token uint64) uint64 {
	return token >> 40
}

// FastHashU64 matches metatron_core::fast_hash_u64 bit-for-bit.
func FastHashU64(x uint64) uint64 {
	x ^= x >> 33
	x *= 0xFF51AFD7ED558CCD
	x ^= x >> 33
	x *= 0xC4CEB9FE1A85EC53
	return x ^ (x >> 33)
}

// FastHashBytes matches metatron_core::fast_hash_bytes bit-for-bit.
func FastHashBytes(b []byte) uint64 {
	h := uint64(0x9E3779B97F4A7C15) ^ uint64(len(b))
	i := 0
	for ; i+8 <= len(b); i += 8 {
		w := binary.LittleEndian.Uint64(b[i : i+8])
		h = (h ^ w) * 0xBF58476D1CE4E5B9
		h ^= h >> 27
	}
	for ; i < len(b); i++ {
		h = (h ^ uint64(b[i])) * 0x94D049BB133111EB
		h ^= h >> 31
	}
	return FastHashU64(h)
}

// FastHashKey matches metatron_core::fast_hash_key bit-for-bit.
func FastHashKey(nsID uint32, key []byte) uint64 {
	kh := FastHashBytes(key)
	return FastHashU64(kh ^ (uint64(nsID) * 0x9E3779B97F4A7C15))
}

// RouteKeySlot matches metatron_core::route_key_slot bit-for-bit.
func RouteKeySlot(nsID uint32, key []byte) uint16 {
	return uint16(FastHashKey(nsID, key) & uint64(ClusterSlots-1))
}

// RouteQueueSlot matches metatron_core::route_queue_slot bit-for-bit.
func RouteQueueSlot(nsID uint32, queue string) uint16 {
	return RouteKeySlot(nsID, []byte(queue))
}

type AuthResp struct {
	NsID  uint32
	Perms uint32
}

type NamespaceSpec struct {
	NsID          uint32
	Name          string
	Mode          NamespaceMode
	RAMLimitBytes uint64
	DefaultTTLMs  uint64
}

type NsCreateReq struct {
	Spec              NamespaceSpec
	ReplicationMode   ReplicationMode
	ReplicationFactor uint8
	DurablePartitions uint16
}

type NsStatsResp struct {
	Spec       NamespaceSpec
	UsedBytes  uint64
	KeyCount   uint64
	QueueCount uint32
	CacheAdmit bool
	SysRAMPct  uint8
}

type SetItem struct {
	Key    []byte
	Value  []byte
	TTLMs  uint64
	Pinned bool
}

type RateLimitResp struct {
	Allowed      bool
	Remaining    uint32
	RetryAfterMs uint64
	AnalyzeBytes []byte
}

type LeaseResp struct {
	Acquired     bool
	FencingToken uint64
	AnalyzeBytes []byte
}

type ZRangeItem struct {
	Member []byte
	Score  float64
}

type BitMaskReq struct {
	Key        []byte
	ByteOffset uint32
	Op         BitOpKind
	Mask       []byte
	TTLMs      uint64
	Pinned     bool
}

type BitMaskResp struct {
	Previous     []byte
	Current      []byte
	Popcount     uint64
	AnalyzeBytes []byte
}

type BitOpReq struct {
	Op      BitOpKind
	DstKey  []byte
	SrcKeys [][]byte
	TTLMs   uint64
	Pinned  bool
}

type BitOpResp struct {
	ByteLen      uint64
	Popcount     uint64
	AnalyzeBytes []byte
}

type QEnqueueReq struct {
	Queue      string
	DedupKey   []byte
	Priority   JobPriority
	DelayMs    uint64
	MaxRetries uint16
	Payload    []byte
}

type QEnqueueResp struct {
	JobID         uint64
	DedupCacheHit bool
	CachedResult  []byte
	AnalyzeBytes  []byte
}

type QLeaseJobResp struct {
	HasJob       bool
	JobID        uint64
	FencingToken uint64
	Attempts     uint16
	DedupKey     []byte
	Payload      []byte
	AnalyzeBytes []byte
}

type QAckReq struct {
	Queue        string
	JobID        uint64
	FencingToken uint64
	Result       []byte
	ResultTTLMs  uint64
}

type QAckResp struct {
	OK                   bool
	CacheSkippedPressure bool
	AnalyzeBytes         []byte
}

type QDlqItem struct {
	JobID    uint64
	Attempts uint16
	Payload  []byte
}

type QStatsResp struct {
	ReadyHigh     uint64
	ReadyNormal   uint64
	ReadyLow      uint64
	Delayed       uint64
	Inflight      uint64
	DLQ           uint64
	QueueRAMUsed  uint64
	QueueRAMLimit uint64
}

type ClusterNodeStatus struct {
	NodeID     uint32
	ClientAddr string
	PeerAddr   string
	CoreCount  uint16
	Alive      bool
}

type ClusterDurableGroupStatus struct {
	NsID              uint32
	PartitionID       uint16
	TermEpoch         uint64
	PrimaryNode       uint32
	ReplicaNodes      []uint32
	ReplicationMode   ReplicationMode
	ReplicationFactor uint8
}

type ClusterStatusResp struct {
	ClusterEnabled bool
	NodeID         uint32
	RaftRole       string
	RaftTerm       uint64
	HasLeader      bool
	LeaderID       uint32
	TopologyEpoch  uint64
	Nodes          []ClusterNodeStatus
	DurableGroups  []ClusterDurableGroupStatus
}

type ClusterNodeEndpoint struct {
	NodeID     uint32
	ClientAddr string
	Alive      bool
}

type DurablePartitionRoute struct {
	NsID            uint32
	PartitionID     uint16
	TotalPartitions uint16
	PrimaryNode     uint32
	ReplicaNodes    []uint32
}

type ClusterSlotsResp struct {
	TopologyEpoch uint64
	SlotOwners    []uint32
	Nodes         []ClusterNodeEndpoint
	DurableRoutes []DurablePartitionRoute
}
