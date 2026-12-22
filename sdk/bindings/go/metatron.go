package metatron

/*
#cgo CFLAGS: -I${SRCDIR}/../../metatron-client/include
#cgo LDFLAGS: -L${SRCDIR}/../../metatron-client/target/release -lmetatron_client -Wl,-rpath,${SRCDIR}/../../metatron-client/target/release
#include <stdlib.h>
#include "metatron.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

type AuthResult struct {
	NsID  uint32
	Perms uint32
}

type RateLimitResult struct {
	Allowed      bool
	Remaining    uint32
	RetryAfterMs uint64
}

type LeaseResult struct {
	Acquired     bool
	FencingToken uint64
}

type EnqueueResult struct {
	JobID         uint64
	DedupCacheHit bool
	CachedResult  []byte
}

type LeasedJob struct {
	JobID        uint64
	FencingToken uint64
	Attempts     uint16
	DedupKey     []byte
	Payload      []byte
}

type AckResult struct {
	OK                   bool
	CacheSkippedPressure bool
}

const (
	BitOpAnd    uint8 = C.MTR_BITOP_AND
	BitOpOr     uint8 = C.MTR_BITOP_OR
	BitOpXor    uint8 = C.MTR_BITOP_XOR
	BitOpNot    uint8 = C.MTR_BITOP_NOT
	BitOpAndNot uint8 = C.MTR_BITOP_ANDNOT
)

type BitMaskResult struct {
	Previous []byte
	Current  []byte
	Popcount uint64
}

type BitOpResult struct {
	ByteLen  uint64
	Popcount uint64
}

type Client struct {
	h *C.MetatronHandle
}

func Connect(addr string) (*Client, error) {
	cAddr := C.CString(addr)
	defer C.free(unsafe.Pointer(cAddr))

	h := C.mtr_connect(cAddr)
	if h == nil {
		return nil, errors.New(C.GoString(C.mtr_last_error(nil)))
	}
	return &Client{h: h}, nil
}

func (c *Client) Close() {
	if c.h != nil {
		C.mtr_close(c.h)
		c.h = nil
	}
}

func (c *Client) err(rc C.int32_t) error {
	if rc == C.MTR_OK {
		return nil
	}
	return fmt.Errorf("metatron(%d): %s", int32(rc), C.GoString(C.mtr_last_error(c.h)))
}

func bytePtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func copyAndFree(b C.MtrBytes) []byte {
	defer C.mtr_free_bytes(b)
	if b.ptr == nil || b.len == 0 {
		return []byte{}
	}
	return C.GoBytes(unsafe.Pointer(b.ptr), C.int(b.len))
}

func (c *Client) Auth(nsID uint32, user, pass string) (AuthResult, error) {
	cUser := C.CString(user)
	defer C.free(unsafe.Pointer(cUser))
	cPass := C.CString(pass)
	defer C.free(unsafe.Pointer(cPass))

	var outNs, outPerms C.uint32_t
	rc := C.mtr_auth(c.h, C.uint32_t(nsID), cUser, cPass, &outNs, &outPerms)
	if rc != C.MTR_OK {
		return AuthResult{}, c.err(rc)
	}
	return AuthResult{NsID: uint32(outNs), Perms: uint32(outPerms)}, nil
}

func (c *Client) Ping() error {
	return c.err(C.mtr_ping(c.h))
}

func (c *Client) Set(key, val []byte, ttlMs uint64, pinned bool) error {
	kp, kl := bytePtr(key)
	vp, vl := bytePtr(val)
	var pin C.uint8_t
	if pinned {
		pin = 1
	}
	return c.err(C.mtr_set(c.h, kp, kl, vp, vl, C.uint64_t(ttlMs), pin))
}

func (c *Client) Get(key []byte) ([]byte, bool, error) {
	kp, kl := bytePtr(key)
	var found C.uint8_t
	var raw C.MtrBytes
	rc := C.mtr_get(c.h, kp, kl, &found, &raw)
	if rc != C.MTR_OK {
		return nil, false, c.err(rc)
	}
	if found == 0 {
		C.mtr_free_bytes(raw)
		return nil, false, nil
	}
	return copyAndFree(raw), true, nil
}

func (c *Client) Del(key []byte) (bool, error) {
	kp, kl := bytePtr(key)
	var deleted C.uint8_t
	rc := C.mtr_del(c.h, kp, kl, &deleted)
	if rc != C.MTR_OK {
		return false, c.err(rc)
	}
	return deleted != 0, nil
}

func (c *Client) Cas(key []byte, expected []byte, hasExpected bool, newVal []byte, ttlMs uint64) (bool, error) {
	kp, kl := bytePtr(key)
	ep, el := bytePtr(expected)
	np, nl := bytePtr(newVal)
	var opts C.MtrCasOpts
	if hasExpected {
		opts.expected_ptr = ep
		opts.expected_len = el
		opts.has_expected = 1
	}
	opts.new_val_ptr = np
	opts.new_val_len = nl
	opts.ttl_ms = C.uint64_t(ttlMs)

	var swapped C.uint8_t
	rc := C.mtr_cas(c.h, kp, kl, &opts, &swapped)
	if rc != C.MTR_OK {
		return false, c.err(rc)
	}
	return swapped != 0, nil
}

func (c *Client) Incr(key []byte, delta int64, ttlMs uint64) (int64, error) {
	kp, kl := bytePtr(key)
	var out C.int64_t
	rc := C.mtr_incr(c.h, kp, kl, C.int64_t(delta), C.uint64_t(ttlMs), &out)
	if rc != C.MTR_OK {
		return 0, c.err(rc)
	}
	return int64(out), nil
}

func (c *Client) RateLimit(key []byte, limit uint32, windowMs uint64, cost uint32) (RateLimitResult, error) {
	kp, kl := bytePtr(key)
	var raw C.MtrRateLimitResult
	rc := C.mtr_rate_limit(c.h, kp, kl, C.uint32_t(limit), C.uint64_t(windowMs), C.uint32_t(cost), &raw)
	if rc != C.MTR_OK {
		return RateLimitResult{}, c.err(rc)
	}
	return RateLimitResult{
		Allowed:      raw.allowed != 0,
		Remaining:    uint32(raw.remaining),
		RetryAfterMs: uint64(raw.retry_after_ms),
	}, nil
}

func (c *Client) LeaseAcquire(key, owner []byte, ttlMs uint64) (LeaseResult, error) {
	kp, kl := bytePtr(key)
	op, ol := bytePtr(owner)
	var raw C.MtrLeaseResult
	rc := C.mtr_lease_acquire(c.h, kp, kl, op, ol, C.uint64_t(ttlMs), &raw)
	if rc != C.MTR_OK {
		return LeaseResult{}, c.err(rc)
	}
	return LeaseResult{Acquired: raw.acquired != 0, FencingToken: uint64(raw.fencing_token)}, nil
}

func (c *Client) LeaseRenew(key, owner []byte, fencingToken, ttlMs uint64) (LeaseResult, error) {
	kp, kl := bytePtr(key)
	op, ol := bytePtr(owner)
	opts := C.MtrLeaseOpts{
		owner_ptr:     op,
		owner_len:     ol,
		fencing_token: C.uint64_t(fencingToken),
		ttl_ms:        C.uint64_t(ttlMs),
	}
	var raw C.MtrLeaseResult
	rc := C.mtr_lease_renew(c.h, kp, kl, &opts, &raw)
	if rc != C.MTR_OK {
		return LeaseResult{}, c.err(rc)
	}
	return LeaseResult{Acquired: raw.acquired != 0, FencingToken: uint64(raw.fencing_token)}, nil
}

func (c *Client) LeaseRelease(key, owner []byte, fencingToken uint64) (bool, error) {
	kp, kl := bytePtr(key)
	op, ol := bytePtr(owner)
	opts := C.MtrLeaseOpts{
		owner_ptr:     op,
		owner_len:     ol,
		fencing_token: C.uint64_t(fencingToken),
	}
	var released C.uint8_t
	rc := C.mtr_lease_release(c.h, kp, kl, &opts, &released)
	if rc != C.MTR_OK {
		return false, c.err(rc)
	}
	return released != 0, nil
}

func (c *Client) QEnqueue(queue string, payload []byte, dedupKey []byte, priority uint8, delayMs uint64, maxRetries uint16) (EnqueueResult, error) {
	cQueue := C.CString(queue)
	defer C.free(unsafe.Pointer(cQueue))

	pp, pl := bytePtr(payload)
	var opts C.MtrEnqueueOpts
	if dedupKey != nil {
		dp, dl := bytePtr(dedupKey)
		opts.dedup_ptr = dp
		opts.dedup_len = dl
		opts.has_dedup = 1
	}
	opts.priority = C.uint8_t(priority)
	opts.delay_ms = C.uint64_t(delayMs)
	opts.max_retries = C.uint16_t(maxRetries)
	opts.payload_ptr = pp
	opts.payload_len = pl

	var raw C.MtrEnqueueResult
	rc := C.mtr_q_enqueue(c.h, cQueue, &opts, &raw)
	if rc != C.MTR_OK {
		return EnqueueResult{}, c.err(rc)
	}
	res := EnqueueResult{
		JobID:         uint64(raw.job_id),
		DedupCacheHit: raw.dedup_cache_hit != 0,
	}
	if raw.has_cached_result != 0 {
		res.CachedResult = copyAndFree(raw.cached_result)
	} else {
		C.mtr_free_bytes(raw.cached_result)
	}
	return res, nil
}

func (c *Client) QLeaseJob(queue string, visibilityMs uint64) (*LeasedJob, error) {
	cQueue := C.CString(queue)
	defer C.free(unsafe.Pointer(cQueue))

	var raw C.MtrLeaseJobResult
	rc := C.mtr_q_lease_job(c.h, cQueue, C.uint64_t(visibilityMs), &raw)
	if rc != C.MTR_OK {
		return nil, c.err(rc)
	}
	if raw.has_job == 0 {
		C.mtr_free_bytes(raw.dedup_key)
		C.mtr_free_bytes(raw.payload)
		return nil, nil
	}
	job := &LeasedJob{
		JobID:        uint64(raw.job_id),
		FencingToken: uint64(raw.fencing_token),
		Attempts:     uint16(raw.attempts),
		Payload:      copyAndFree(raw.payload),
	}
	if raw.has_dedup != 0 {
		job.DedupKey = copyAndFree(raw.dedup_key)
	} else {
		C.mtr_free_bytes(raw.dedup_key)
	}
	return job, nil
}

func (c *Client) QAck(queue string, jobID, fencingToken uint64, result []byte, resultTTLMs uint64) (AckResult, error) {
	cQueue := C.CString(queue)
	defer C.free(unsafe.Pointer(cQueue))

	var opts C.MtrAckOpts
	opts.job_id = C.uint64_t(jobID)
	opts.fencing_token = C.uint64_t(fencingToken)
	if result != nil {
		rp, rl := bytePtr(result)
		opts.result_ptr = rp
		opts.result_len = rl
		opts.has_result = 1
	}
	opts.result_ttl_ms = C.uint64_t(resultTTLMs)

	var raw C.MtrAckResult
	rc := C.mtr_q_ack(c.h, cQueue, &opts, &raw)
	if rc != C.MTR_OK {
		return AckResult{}, c.err(rc)
	}
	return AckResult{
		OK:                   raw.ok != 0,
		CacheSkippedPressure: raw.cache_skipped_pressure != 0,
	}, nil
}

func (c *Client) QNack(queue string, jobID, fencingToken, requeueDelayMs uint64) (bool, error) {
	cQueue := C.CString(queue)
	defer C.free(unsafe.Pointer(cQueue))

	var ok C.uint8_t
	rc := C.mtr_q_nack(c.h, cQueue, C.uint64_t(jobID), C.uint64_t(fencingToken), C.uint64_t(requeueDelayMs), &ok)
	if rc != C.MTR_OK {
		return false, c.err(rc)
	}
	return ok != 0, nil
}

func (c *Client) BitSet(key []byte, bitOffset uint64, value bool, ttlMs uint64, pinned bool) (bool, error) {
	kp, kl := bytePtr(key)
	var v, p C.uint8_t
	if value {
		v = 1
	}
	if pinned {
		p = 1
	}
	opts := C.MtrBitSetOpts{
		bit_offset: C.uint64_t(bitOffset),
		value:      v,
		ttl_ms:     C.uint64_t(ttlMs),
		pinned:     p,
	}
	var prev C.uint8_t
	rc := C.mtr_bit_set(c.h, kp, kl, &opts, &prev)
	if rc != C.MTR_OK {
		return false, c.err(rc)
	}
	return prev != 0, nil
}

func (c *Client) BitGet(key []byte, bitOffset uint64) (bool, error) {
	kp, kl := bytePtr(key)
	var val C.uint8_t
	rc := C.mtr_bit_get(c.h, kp, kl, C.uint64_t(bitOffset), &val)
	if rc != C.MTR_OK {
		return false, c.err(rc)
	}
	return val != 0, nil
}

func (c *Client) BitCount(key []byte, startByte, endByte int64) (uint64, error) {
	kp, kl := bytePtr(key)
	var count C.uint64_t
	rc := C.mtr_bit_count(c.h, kp, kl, C.int64_t(startByte), C.int64_t(endByte), &count)
	if rc != C.MTR_OK {
		return 0, c.err(rc)
	}
	return uint64(count), nil
}

func (c *Client) BitPos(key []byte, bit bool, startByte, endByte int64) (int64, error) {
	kp, kl := bytePtr(key)
	var b C.uint8_t
	if bit {
		b = 1
	}
	var pos C.int64_t
	rc := C.mtr_bit_pos(c.h, kp, kl, b, C.int64_t(startByte), C.int64_t(endByte), &pos)
	if rc != C.MTR_OK {
		return -1, c.err(rc)
	}
	return int64(pos), nil
}

func (c *Client) BitMask(key []byte, byteOffset uint32, op uint8, mask []byte, ttlMs uint64, pinned bool) (BitMaskResult, error) {
	kp, kl := bytePtr(key)
	var p C.uint8_t
	if pinned {
		p = 1
	}
	var cMask unsafe.Pointer
	if len(mask) > 0 {
		cMask = C.CBytes(mask)
		defer C.free(cMask)
	}
	opts := C.MtrBitMaskOpts{
		byte_offset: C.uint32_t(byteOffset),
		op:          C.uint8_t(op),
		mask_ptr:    (*C.uint8_t)(cMask),
		mask_len:    C.size_t(len(mask)),
		ttl_ms:      C.uint64_t(ttlMs),
		pinned:      p,
	}
	var raw C.MtrBitMaskResult
	rc := C.mtr_bit_mask(c.h, kp, kl, &opts, &raw)
	if rc != C.MTR_OK {
		return BitMaskResult{}, c.err(rc)
	}
	return BitMaskResult{
		Previous: copyAndFree(raw.previous),
		Current:  copyAndFree(raw.current),
		Popcount: uint64(raw.popcount),
	}, nil
}

func (c *Client) BitOp(op uint8, dstKey []byte, srcKeys [][]byte, ttlMs uint64, pinned bool) (BitOpResult, error) {
	dp, dl := bytePtr(dstKey)
	var p C.uint8_t
	if pinned {
		p = 1
	}
	n := len(srcKeys)
	var ptrsMem unsafe.Pointer
	var lensMem unsafe.Pointer
	cKeys := make([]unsafe.Pointer, 0, n)
	defer func() {
		for _, ptr := range cKeys {
			C.free(ptr)
		}
		if ptrsMem != nil {
			C.free(ptrsMem)
		}
		if lensMem != nil {
			C.free(lensMem)
		}
	}()
	if n > 0 {
		ptrsMem = C.malloc(C.size_t(n) * C.size_t(unsafe.Sizeof((*C.uint8_t)(nil))))
		lensMem = C.malloc(C.size_t(n) * C.size_t(unsafe.Sizeof(C.size_t(0))))
		ptrsSlice := unsafe.Slice((**C.uint8_t)(ptrsMem), n)
		lensSlice := unsafe.Slice((*C.size_t)(lensMem), n)
		for i, k := range srcKeys {
			if len(k) > 0 {
				ck := C.CBytes(k)
				cKeys = append(cKeys, ck)
				ptrsSlice[i] = (*C.uint8_t)(ck)
				lensSlice[i] = C.size_t(len(k))
			} else {
				ptrsSlice[i] = nil
				lensSlice[i] = 0
			}
		}
	}
	opts := C.MtrBitOpOpts{
		op:        C.uint8_t(op),
		src_ptrs:  (**C.uint8_t)(ptrsMem),
		src_lens:  (*C.size_t)(lensMem),
		src_count: C.size_t(n),
		ttl_ms:    C.uint64_t(ttlMs),
		pinned:    p,
	}
	var raw C.MtrBitOpResult
	rc := C.mtr_bit_op(c.h, dp, dl, &opts, &raw)
	if rc != C.MTR_OK {
		return BitOpResult{}, c.err(rc)
	}
	return BitOpResult{
		ByteLen:  uint64(raw.byte_len),
		Popcount: uint64(raw.popcount),
	}, nil
}

func (c *Client) SetAnalyze(enabled bool) {
	var v C.uint8_t
	if enabled {
		v = 1
	}
	C.mtr_set_analyze(c.h, v)
}

func (c *Client) SetPerf(enabled bool) {
	var v C.uint8_t
	if enabled {
		v = 1
	}
	C.mtr_set_perf(c.h, v)
}

func (c *Client) LastAnalyze() ([]byte, bool, error) {
	var has C.uint8_t
	var raw C.MtrBytes
	rc := C.mtr_last_analyze(c.h, &has, &raw)
	if rc != C.MTR_OK {
		C.mtr_free_bytes(raw)
		return nil, false, c.err(rc)
	}
	if has == 0 {
		C.mtr_free_bytes(raw)
		return nil, false, nil
	}
	return copyAndFree(raw), true, nil
}
