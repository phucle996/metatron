package metatron

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"
)

// Client is a thread-safe pure-Go MTR1 client for Metatron (CGO_ENABLED=0).
type Client struct {
	mu          sync.Mutex
	conn        net.Conn
	nsID        uint32
	perms       uint32
	nextReqID   uint32
	crc32c      bool
	analyze     bool
	perf        bool
	readReplica bool
	timeout     time.Duration
	lastAnalyze []byte
}

func Connect(addr string, nsID uint32, username, password string) (*Client, error) {
	return ConnectTimeout(addr, nsID, username, password, 5*time.Second)
}

func ConnectTimeout(addr string, nsID uint32, username, password string, dialTimeout time.Duration) (*Client, error) {
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	c := newClientFromConn(conn)
	if _, err := c.Auth(nsID, username, password); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func ConnectTLS(addr string, tlsCfg *tls.Config, nsID uint32, username, password string) (*Client, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	if err != nil {
		return nil, err
	}
	c := newClientFromConn(conn)
	if _, err := c.Auth(nsID, username, password); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func newClientFromConn(conn net.Conn) *Client {
	return &Client{
		conn:      conn,
		nextReqID: 1,
		crc32c:    true,
	}
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

func (c *Client) SetTimeout(d time.Duration) {
	c.mu.Lock()
	c.timeout = d
	c.mu.Unlock()
}

func (c *Client) SetCRC32C(enabled bool) {
	c.mu.Lock()
	c.crc32c = enabled
	c.mu.Unlock()
}

func (c *Client) SetAnalyze(enabled bool) {
	c.mu.Lock()
	c.analyze = enabled
	c.mu.Unlock()
}

func (c *Client) SetPerf(enabled bool) {
	c.mu.Lock()
	c.perf = enabled
	c.mu.Unlock()
}

func (c *Client) SetReadReplica(enabled bool) {
	c.mu.Lock()
	c.readReplica = enabled
	c.mu.Unlock()
}

func (c *Client) NsID() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nsID
}

func (c *Client) SetNsID(nsID uint32) {
	c.mu.Lock()
	c.nsID = nsID
	c.mu.Unlock()
}

func (c *Client) Perms() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.perms
}

func (c *Client) LastAnalyze() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.lastAnalyze) == 0 {
		return nil
	}
	cp := make([]byte, len(c.lastAnalyze))
	copy(cp, c.lastAnalyze)
	return cp
}

func (c *Client) defaultFlagsLocked() uint32 {
	var f uint32
	if c.crc32c {
		f |= FlagCRC32C
	}
	if c.analyze {
		f |= FlagAnalyze
	}
	if c.perf {
		f |= FlagPerf
	}
	if c.readReplica {
		f |= FlagReadReplica
	}
	return f
}

func (c *Client) allocReqIDLocked() uint32 {
	id := c.nextReqID
	c.nextReqID++
	if c.nextReqID == 0 {
		c.nextReqID = 1
	}
	return id
}

func (c *Client) roundtripLocked(op Op, flags uint32, nsID uint32, payload []byte) (frame, error) {
	if c.conn == nil {
		return frame{}, fmt.Errorf("metatron: client is closed")
	}
	if c.timeout > 0 {
		_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
	} else {
		_ = c.conn.SetDeadline(time.Time{})
	}
	reqID := c.allocReqIDLocked()
	if len(payload) <= MTR1MaxFrameLen {
		f := frame{
			Header: frameHeader{
				Opcode: op,
				Flags:  flags,
				ReqID:  reqID,
				NsID:   nsID,
			},
			Payload: payload,
		}
		if err := writeFrame(c.conn, f); err != nil {
			return frame{}, err
		}
	} else {
		totalChunks := (len(payload) + MTR1MaxFrameLen - 1) / MTR1MaxFrameLen
		for idx := 0; idx < totalChunks; idx++ {
			lo := idx * MTR1MaxFrameLen
			hi := lo + MTR1MaxFrameLen
			if hi > len(payload) {
				hi = len(payload)
			}
			cf := FlagChunkMore
			if idx+1 == totalChunks {
				cf = FlagChunkEnd
			}
			f := frame{
				Header: frameHeader{
					Opcode:   op,
					Flags:    flags | cf,
					ReqID:    reqID,
					NsID:     nsID,
					ChunkSeq: uint32(idx),
				},
				Payload: payload[lo:hi],
			}
			if err := writeFrame(c.conn, f); err != nil {
				return frame{}, err
			}
		}
	}
	return c.recvChunkedLocked(reqID)
}

func (c *Client) recvChunkedLocked(expectedReqID uint32) (frame, error) {
	var expectedSeq uint32
	var combined []byte
	var lastHeader frameHeader
	active := false

	for {
		f, err := readFrame(c.conn)
		if err != nil {
			return frame{}, err
		}
		if f.Header.ReqID != expectedReqID {
			return frame{}, fmt.Errorf("metatron: req_id mismatch: expected %d, got %d", expectedReqID, f.Header.ReqID)
		}
		cf := f.Header.Flags & chunkFlagsMask
		switch cf {
		case 0:
			if active {
				return frame{}, fmt.Errorf("metatron: missing chunk flag in active chunk stream")
			}
			if f.Header.Opcode == OpErr {
				return frame{}, decodeErrResp(f.Payload)
			}
			return f, nil
		case FlagChunkMore:
			if f.Header.ChunkSeq != expectedSeq {
				return frame{}, fmt.Errorf("metatron: chunk_seq mismatch: expected %d, got %d", expectedSeq, f.Header.ChunkSeq)
			}
			expectedSeq++
			active = true
			lastHeader = f.Header
			combined = append(combined, f.Payload...)
		case FlagChunkEnd:
			if f.Header.ChunkSeq != expectedSeq {
				return frame{}, fmt.Errorf("metatron: chunk_seq mismatch: expected %d, got %d", expectedSeq, f.Header.ChunkSeq)
			}
			lastHeader = f.Header
			combined = append(combined, f.Payload...)
			lastHeader.PayloadLen = uint32(len(combined))
			if lastHeader.Opcode == OpErr {
				return frame{}, decodeErrResp(combined)
			}
			return frame{Header: lastHeader, Payload: combined}, nil
		case FlagChunkAbort:
			return frame{}, fmt.Errorf("metatron: server aborted chunked response")
		default:
			return frame{}, fmt.Errorf("metatron: invalid chunk flags 0x%x", cf)
		}
	}
}

func (c *Client) Auth(nsID uint32, username, password string) (AuthResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastAnalyze = nil
	var flags uint32
	if c.crc32c {
		flags |= FlagCRC32C
	}
	resp, err := c.roundtripLocked(OpAuth, flags, nsID, encodeAuthReq(username, password))
	if err != nil {
		return AuthResp{}, err
	}
	auth, err := decodeAuthResp(resp.Payload)
	if err != nil {
		return AuthResp{}, err
	}
	if nsID != 0 && auth.NsID != nsID {
		return AuthResp{}, fmt.Errorf("metatron: auth namespace mismatch: requested %d, got %d", nsID, auth.NsID)
	}
	c.nsID = auth.NsID
	c.perms = auth.Perms
	return auth, nil
}

func (c *Client) Ping() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastAnalyze = nil
	resp, err := c.roundtripLocked(OpPing, c.defaultFlagsLocked(), c.nsID, nil)
	if err != nil {
		return err
	}
	if resp.Header.Opcode != OpPong && resp.Header.Opcode != OpOk {
		return fmt.Errorf("metatron: unexpected ping response opcode 0x%04x", resp.Header.Opcode)
	}
	if resp.Header.Flags&(FlagAnalyze|FlagPerf) != 0 && len(resp.Payload) > 0 {
		c.lastAnalyze = resp.Payload
	}
	return nil
}

// --- Admin / Namespace / RBAC ---

func (c *Client) NsCreate(req NsCreateReq) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.roundtripLocked(OpNsCreate, c.defaultFlagsLocked(), c.nsID, encodeNsCreateReq(req))
	return err
}

func (c *Client) NsDrop(nsID uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.roundtripLocked(OpNsDrop, c.defaultFlagsLocked(), c.nsID, encodeNsDropReq(nsID))
	return err
}

func (c *Client) NsList() ([]NsStatsResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpNsList, c.defaultFlagsLocked(), c.nsID, nil)
	if err != nil {
		return nil, err
	}
	return decodeNsListResp(resp.Payload)
}

func (c *Client) NsStats() (NsStatsResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpNsStats, c.defaultFlagsLocked(), c.nsID, nil)
	if err != nil {
		return NsStatsResp{}, err
	}
	return decodeNsStatsResp(resp.Payload)
}

func (c *Client) UserGrant(username string, password *string, nsID, perms uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.roundtripLocked(OpUserGrant, c.defaultFlagsLocked(), c.nsID, encodeUserGrantReq(username, password, nsID, perms))
	return err
}

func (c *Client) UserRevoke(username string, nsID uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.roundtripLocked(OpUserRevoke, c.defaultFlagsLocked(), c.nsID, encodeUserRevokeReq(username, nsID))
	return err
}

// --- KV Operations ---

func (c *Client) Get(key []byte) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpGet, c.defaultFlagsLocked(), c.nsID, encodeKeyReq(key))
	if err != nil {
		return nil, false, err
	}
	val, ok, analyze, err := decodeValueResp(resp.Payload)
	c.lastAnalyze = analyze
	return val, ok, err
}

func (c *Client) Set(key, value []byte, ttlMs uint64, pinned bool) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpSet, c.defaultFlagsLocked(), c.nsID, encodeSetReq(SetItem{
		Key: key, Value: value, TTLMs: ttlMs, Pinned: pinned,
	}))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) MGet(keys [][]byte) ([][]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpMGet, c.defaultFlagsLocked(), c.nsID, encodeMGetReq(keys))
	if err != nil {
		return nil, err
	}
	vals, analyze, err := decodeMGetResp(resp.Payload)
	c.lastAnalyze = analyze
	return vals, err
}

func (c *Client) MSet(items []SetItem) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpMSet, c.defaultFlagsLocked(), c.nsID, encodeMSetReq(items))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) Del(key []byte) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpDel, c.defaultFlagsLocked(), c.nsID, encodeKeyReq(key))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) Cas(key, expected, newValue []byte, ttlMs uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpCas, c.defaultFlagsLocked(), c.nsID, encodeCasReq(key, expected, newValue, ttlMs))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) Incr(key []byte, delta int64, ttlMs uint64) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpIncr, c.defaultFlagsLocked(), c.nsID, encodeIncrReq(key, delta, ttlMs))
	if err != nil {
		return 0, err
	}
	v, analyze, err := decodeIncrResp(resp.Payload)
	c.lastAnalyze = analyze
	return v, err
}

func (c *Client) TTL(key []byte) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpTTL, c.defaultFlagsLocked(), c.nsID, encodeKeyReq(key))
	if err != nil {
		return 0, err
	}
	return decodeTTLResp(resp.Payload)
}

func (c *Client) Touch(key []byte, ttlMs uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpTouch, c.defaultFlagsLocked(), c.nsID, encodeTouchReq(key, ttlMs))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

// --- Coordination & Rich Data Structures ---

func (c *Client) RateLimit(key []byte, limit uint32, windowMs uint64, cost uint32) (RateLimitResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpRateLimit, c.defaultFlagsLocked(), c.nsID, encodeRateLimitReq(key, limit, windowMs, cost))
	if err != nil {
		return RateLimitResp{}, err
	}
	out, err := decodeRateLimitResp(resp.Payload)
	c.lastAnalyze = out.AnalyzeBytes
	return out, err
}

func (c *Client) LeaseAcquire(key, owner []byte, ttlMs uint64) (LeaseResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpLeaseAcquire, c.defaultFlagsLocked(), c.nsID, encodeLeaseAcquireReq(key, owner, ttlMs))
	if err != nil {
		return LeaseResp{}, err
	}
	out, err := decodeLeaseResp(resp.Payload)
	c.lastAnalyze = out.AnalyzeBytes
	return out, err
}

func (c *Client) LeaseRenew(key, owner []byte, fencingToken, ttlMs uint64) (LeaseResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpLeaseRenew, c.defaultFlagsLocked(), c.nsID, encodeLeaseRenewReq(key, owner, fencingToken, ttlMs))
	if err != nil {
		return LeaseResp{}, err
	}
	out, err := decodeLeaseResp(resp.Payload)
	c.lastAnalyze = out.AnalyzeBytes
	return out, err
}

func (c *Client) LeaseRelease(key, owner []byte, fencingToken uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpLeaseRelease, c.defaultFlagsLocked(), c.nsID, encodeLeaseReleaseReq(key, owner, fencingToken))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) HGet(key, field []byte) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpHGet, c.defaultFlagsLocked(), c.nsID, encodeHGetDelReq(key, field))
	if err != nil {
		return nil, false, err
	}
	val, ok, analyze, err := decodeValueResp(resp.Payload)
	c.lastAnalyze = analyze
	return val, ok, err
}

func (c *Client) HSet(key, field, value []byte, ttlMs uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpHSet, c.defaultFlagsLocked(), c.nsID, encodeHSetReq(key, field, value, ttlMs))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) HDel(key, field []byte) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpHDel, c.defaultFlagsLocked(), c.nsID, encodeHGetDelReq(key, field))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) ZAdd(key []byte, score float64, member []byte, ttlMs uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpZAdd, c.defaultFlagsLocked(), c.nsID, encodeZAddReq(key, score, member, ttlMs))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) ZRange(key []byte, start, stop int32) ([]ZRangeItem, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpZRange, c.defaultFlagsLocked(), c.nsID, encodeZRangeReq(key, start, stop))
	if err != nil {
		return nil, err
	}
	items, analyze, err := decodeZRangeResp(resp.Payload)
	c.lastAnalyze = analyze
	return items, err
}

func (c *Client) ZRem(key, member []byte) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpZRem, c.defaultFlagsLocked(), c.nsID, encodeZRemReq(key, member))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

// --- Hardware Bitmaps & Bitmasks ---

func (c *Client) BitSet(key []byte, bitOffset uint64, value bool, ttlMs uint64, pinned bool) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpBitSet, c.defaultFlagsLocked(), c.nsID, encodeBitSetReq(key, bitOffset, value, ttlMs, pinned))
	if err != nil {
		return false, err
	}
	prev, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return prev, err
}

func (c *Client) BitGet(key []byte, bitOffset uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpBitGet, c.defaultFlagsLocked(), c.nsID, encodeBitGetReq(key, bitOffset))
	if err != nil {
		return false, err
	}
	bit, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return bit, err
}

func (c *Client) BitCount(key []byte, startByte, endByte int64) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpBitCount, c.defaultFlagsLocked(), c.nsID, encodeBitCountReq(key, startByte, endByte))
	if err != nil {
		return 0, err
	}
	cnt, analyze, err := decodeBitCountResp(resp.Payload)
	c.lastAnalyze = analyze
	return cnt, err
}

func (c *Client) BitPos(key []byte, bit bool, startByte, endByte int64) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpBitPos, c.defaultFlagsLocked(), c.nsID, encodeBitPosReq(key, bit, startByte, endByte))
	if err != nil {
		return -1, err
	}
	pos, analyze, err := decodeBitPosResp(resp.Payload)
	c.lastAnalyze = analyze
	return pos, err
}

func (c *Client) BitMask(req BitMaskReq) (BitMaskResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpBitMask, c.defaultFlagsLocked(), c.nsID, encodeBitMaskReq(req))
	if err != nil {
		return BitMaskResp{}, err
	}
	out, err := decodeBitMaskResp(resp.Payload)
	c.lastAnalyze = out.AnalyzeBytes
	return out, err
}

func (c *Client) BitOp(req BitOpReq) (BitOpResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpBitOp, c.defaultFlagsLocked(), c.nsID, encodeBitOpReq(req))
	if err != nil {
		return BitOpResp{}, err
	}
	out, err := decodeBitOpResp(resp.Payload)
	c.lastAnalyze = out.AnalyzeBytes
	return out, err
}

// --- Cache-Integrated Work Queue ---

func (c *Client) QEnqueue(req QEnqueueReq) (QEnqueueResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpQEnqueue, c.defaultFlagsLocked(), c.nsID, encodeQEnqueueReq(req))
	if err != nil {
		return QEnqueueResp{}, err
	}
	out, err := decodeQEnqueueResp(resp.Payload)
	c.lastAnalyze = out.AnalyzeBytes
	return out, err
}

func (c *Client) QLeaseJob(queue string, visibilityMs uint64) (QLeaseJobResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpQLeaseJob, c.defaultFlagsLocked(), c.nsID, encodeQLeaseJobReq(queue, visibilityMs))
	if err != nil {
		return QLeaseJobResp{}, err
	}
	out, err := decodeQLeaseJobResp(resp.Payload)
	c.lastAnalyze = out.AnalyzeBytes
	return out, err
}

func (c *Client) QAck(req QAckReq) (QAckResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpQAck, c.defaultFlagsLocked(), c.nsID, encodeQAckReq(req))
	if err != nil {
		return QAckResp{}, err
	}
	out, err := decodeQAckResp(resp.Payload)
	c.lastAnalyze = out.AnalyzeBytes
	return out, err
}

func (c *Client) QNack(queue string, jobID, fencingToken, requeueDelayMs uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpQNack, c.defaultFlagsLocked(), c.nsID, encodeQNackReq(queue, jobID, fencingToken, requeueDelayMs))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) QDlqPeek(queue string, limit uint32) ([]QDlqItem, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpQDlqPeek, c.defaultFlagsLocked(), c.nsID, encodeQDlqPeekReq(queue, limit))
	if err != nil {
		return nil, err
	}
	return decodeQDlqPeekResp(resp.Payload)
}

func (c *Client) QDlqRequeue(queue string, jobID uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpQDlqRequeue, c.defaultFlagsLocked(), c.nsID, encodeQDlqRequeueReq(queue, jobID))
	if err != nil {
		return false, err
	}
	ok, analyze, err := decodeBoolResp(resp.Payload)
	c.lastAnalyze = analyze
	return ok, err
}

func (c *Client) QStats(queue string) (QStatsResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpQStats, c.defaultFlagsLocked(), c.nsID, encodeQStatsReq(queue))
	if err != nil {
		return QStatsResp{}, err
	}
	return decodeQStatsResp(resp.Payload)
}

// --- Cluster Topology ---

func (c *Client) ClusterStatus() (ClusterStatusResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpClusterStatus, c.defaultFlagsLocked(), c.nsID, nil)
	if err != nil {
		return ClusterStatusResp{}, err
	}
	return decodeClusterStatusResp(resp.Payload)
}

func (c *Client) ClusterSlots() (ClusterSlotsResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundtripLocked(OpClusterSlots, c.defaultFlagsLocked(), c.nsID, nil)
	if err != nil {
		return ClusterSlotsResp{}, err
	}
	return decodeClusterSlotsResp(resp.Payload)
}
