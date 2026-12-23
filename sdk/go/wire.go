package metatron

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/bits"
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

func crc32c(data []byte) uint32 {
	return crc32.Checksum(data, castagnoliTable)
}

type frameHeader struct {
	Magic      [4]byte
	Version    uint16
	Opcode     Op
	Flags      uint32
	ReqID      uint32
	NsID       uint32
	PayloadLen uint32
	CRC32C     uint32
	ChunkSeq   uint32
}

type frame struct {
	Header  frameHeader
	Payload []byte
}

func validateChunkFlags(flags uint32) error {
	if bits.OnesCount32(flags&chunkFlagsMask) > 1 {
		return fmt.Errorf("metatron: mutually exclusive chunk flags set: 0x%x", flags)
	}
	return nil
}

func encodeHeader(h frameHeader) [MTR1HeaderLen]byte {
	var b [MTR1HeaderLen]byte
	copy(b[0:4], h.Magic[:])
	binary.LittleEndian.PutUint16(b[4:6], h.Version)
	binary.LittleEndian.PutUint16(b[6:8], uint16(h.Opcode))
	binary.LittleEndian.PutUint32(b[8:12], h.Flags)
	binary.LittleEndian.PutUint32(b[12:16], h.ReqID)
	binary.LittleEndian.PutUint32(b[16:20], h.NsID)
	binary.LittleEndian.PutUint32(b[20:24], h.PayloadLen)
	binary.LittleEndian.PutUint32(b[24:28], h.CRC32C)
	binary.LittleEndian.PutUint32(b[28:32], h.ChunkSeq)
	return b
}

func decodeHeader(b [MTR1HeaderLen]byte) (frameHeader, error) {
	var h frameHeader
	copy(h.Magic[:], b[0:4])
	if h.Magic != MTR1Magic {
		return h, fmt.Errorf("metatron: invalid MTR1 magic %q", h.Magic[:])
	}
	h.Version = binary.LittleEndian.Uint16(b[4:6])
	if h.Version != MTR1Version {
		return h, fmt.Errorf("metatron: unsupported MTR1 version %d", h.Version)
	}
	h.Opcode = Op(binary.LittleEndian.Uint16(b[6:8]))
	h.Flags = binary.LittleEndian.Uint32(b[8:12])
	if err := validateChunkFlags(h.Flags); err != nil {
		return h, err
	}
	h.ReqID = binary.LittleEndian.Uint32(b[12:16])
	h.NsID = binary.LittleEndian.Uint32(b[16:20])
	h.PayloadLen = binary.LittleEndian.Uint32(b[20:24])
	if int(h.PayloadLen) > MTR1MaxFrameLen {
		return h, fmt.Errorf("metatron: frame payload_len %d exceeds max %d", h.PayloadLen, MTR1MaxFrameLen)
	}
	h.CRC32C = binary.LittleEndian.Uint32(b[24:28])
	h.ChunkSeq = binary.LittleEndian.Uint32(b[28:32])
	return h, nil
}

func writeFrame(w io.Writer, f frame) error {
	if len(f.Payload) > MTR1MaxFrameLen {
		return fmt.Errorf("metatron: payload %d exceeds max frame %d", len(f.Payload), MTR1MaxFrameLen)
	}
	if err := validateChunkFlags(f.Header.Flags); err != nil {
		return err
	}
	if f.Header.Flags&FlagZstd != 0 {
		return fmt.Errorf("metatron: zstd frame compression not enabled in pure-go stdlib client")
	}
	h := f.Header
	h.Magic = MTR1Magic
	h.Version = MTR1Version
	h.PayloadLen = uint32(len(f.Payload))
	if h.Flags&FlagCRC32C != 0 {
		h.CRC32C = crc32c(f.Payload)
	} else {
		h.CRC32C = 0
	}
	raw := encodeHeader(h)
	buf := make([]byte, MTR1HeaderLen+len(f.Payload))
	copy(buf[:MTR1HeaderLen], raw[:])
	copy(buf[MTR1HeaderLen:], f.Payload)
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader) (frame, error) {
	var hdrBuf [MTR1HeaderLen]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return frame{}, err
	}
	h, err := decodeHeader(hdrBuf)
	if err != nil {
		return frame{}, err
	}
	if h.Flags&FlagZstd != 0 {
		return frame{}, fmt.Errorf("metatron: unexpected zstd-compressed response frame")
	}
	payload := make([]byte, h.PayloadLen)
	if h.PayloadLen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return frame{}, err
		}
	}
	if h.Flags&FlagCRC32C != 0 {
		actual := crc32c(payload)
		if actual != h.CRC32C {
			return frame{}, fmt.Errorf("metatron: crc32c mismatch: expected 0x%08x, got 0x%08x", h.CRC32C, actual)
		}
	}
	return frame{Header: h, Payload: payload}, nil
}

type binWriter struct {
	buf []byte
}

func newBinWriter(capHint int) *binWriter {
	return &binWriter{buf: make([]byte, 0, capHint)}
}

func (w *binWriter) u8(v uint8) { w.buf = append(w.buf, v) }
func (w *binWriter) boolVal(v bool) {
	if v {
		w.buf = append(w.buf, 1)
	} else {
		w.buf = append(w.buf, 0)
	}
}
func (w *binWriter) u16(v uint16) { w.buf = binary.LittleEndian.AppendUint16(w.buf, v) }
func (w *binWriter) u32(v uint32) { w.buf = binary.LittleEndian.AppendUint32(w.buf, v) }
func (w *binWriter) i32(v int32)  { w.buf = binary.LittleEndian.AppendUint32(w.buf, uint32(v)) }
func (w *binWriter) u64(v uint64) { w.buf = binary.LittleEndian.AppendUint64(w.buf, v) }
func (w *binWriter) i64(v int64)  { w.buf = binary.LittleEndian.AppendUint64(w.buf, uint64(v)) }
func (w *binWriter) f64(v float64) {
	w.buf = binary.LittleEndian.AppendUint64(w.buf, math.Float64bits(v))
}
func (w *binWriter) bytes(b []byte) {
	w.u32(uint32(len(b)))
	w.buf = append(w.buf, b...)
}
func (w *binWriter) str(s string) {
	w.u32(uint32(len(s)))
	w.buf = append(w.buf, s...)
}
func (w *binWriter) optBytes(b []byte) {
	if b == nil {
		w.u8(0)
		return
	}
	w.u8(1)
	w.bytes(b)
}
func (w *binWriter) optStr(s *string) {
	if s == nil {
		w.u8(0)
		return
	}
	w.u8(1)
	w.str(*s)
}
func (w *binWriter) optU32(v *uint32) {
	if v == nil {
		w.u8(0)
		return
	}
	w.u8(1)
	w.u32(*v)
}

type binReader struct {
	src []byte
	pos int
}

func newBinReader(src []byte) *binReader { return &binReader{src: src} }
func (r *binReader) rem() int            { return len(r.src) - r.pos }

func (r *binReader) take(n int) ([]byte, error) {
	if n < 0 || n > r.rem() {
		return nil, fmt.Errorf("metatron: truncated payload: need %d bytes, have %d", n, r.rem())
	}
	s := r.src[r.pos : r.pos+n]
	r.pos += n
	return s, nil
}

func (r *binReader) u8() (uint8, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *binReader) boolVal() (bool, error) {
	v, err := r.u8()
	if err != nil {
		return false, err
	}
	switch v {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf("metatron: invalid bool byte %d", v)
	}
}

func (r *binReader) u16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func (r *binReader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *binReader) u64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

func (r *binReader) i64() (int64, error) {
	v, err := r.u64()
	return int64(v), err
}

func (r *binReader) f64() (float64, error) {
	v, err := r.u64()
	return math.Float64frombits(v), err
}

func (r *binReader) bytes() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	b, err := r.take(int(n))
	if err != nil {
		return nil, err
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, nil
}

func (r *binReader) str() (string, error) {
	n, err := r.u32()
	if err != nil {
		return "", err
	}
	b, err := r.take(int(n))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *binReader) optBytes() ([]byte, bool, error) {
	tag, err := r.u8()
	if err != nil {
		return nil, false, err
	}
	switch tag {
	case 0:
		return nil, false, nil
	case 1:
		b, err := r.bytes()
		return b, true, err
	default:
		return nil, false, fmt.Errorf("metatron: invalid opt tag %d", tag)
	}
}

func (r *binReader) optU32() (uint32, bool, error) {
	tag, err := r.u8()
	if err != nil {
		return 0, false, err
	}
	switch tag {
	case 0:
		return 0, false, nil
	case 1:
		v, err := r.u32()
		return v, true, err
	default:
		return 0, false, fmt.Errorf("metatron: invalid opt tag %d", tag)
	}
}

func (r *binReader) optU64() (uint64, bool, error) {
	tag, err := r.u8()
	if err != nil {
		return 0, false, err
	}
	switch tag {
	case 0:
		return 0, false, nil
	case 1:
		v, err := r.u64()
		return v, true, err
	default:
		return 0, false, fmt.Errorf("metatron: invalid opt tag %d", tag)
	}
}

func (r *binReader) count(minItemBytes int) (int, error) {
	n, err := r.u32()
	if err != nil {
		return 0, err
	}
	if minItemBytes < 1 {
		minItemBytes = 1
	}
	if int(n) > r.rem()/minItemBytes {
		return 0, fmt.Errorf("metatron: collection count %d exceeds remaining %d bytes", n, r.rem())
	}
	return int(n), nil
}

func (r *binReader) finish() error {
	if r.rem() != 0 {
		return fmt.Errorf("metatron: %d unexpected trailing payload bytes", r.rem())
	}
	return nil
}

func writeNamespaceSpec(w *binWriter, spec NamespaceSpec) {
	w.u32(spec.NsID)
	w.str(spec.Name)
	w.u8(uint8(spec.Mode))
	w.u64(spec.RAMLimitBytes)
	w.u64(spec.DefaultTTLMs)
}

func readNamespaceSpec(r *binReader) (NamespaceSpec, error) {
	var spec NamespaceSpec
	var err error
	if spec.NsID, err = r.u32(); err != nil {
		return spec, err
	}
	if spec.Name, err = r.str(); err != nil {
		return spec, err
	}
	m, err := r.u8()
	if err != nil {
		return spec, err
	}
	spec.Mode = NamespaceMode(m)
	if spec.RAMLimitBytes, err = r.u64(); err != nil {
		return spec, err
	}
	if spec.DefaultTTLMs, err = r.u64(); err != nil {
		return spec, err
	}
	return spec, nil
}

func readNsStats(r *binReader) (NsStatsResp, error) {
	var out NsStatsResp
	var err error
	if out.Spec, err = readNamespaceSpec(r); err != nil {
		return out, err
	}
	if out.UsedBytes, err = r.u64(); err != nil {
		return out, err
	}
	if out.KeyCount, err = r.u64(); err != nil {
		return out, err
	}
	if out.QueueCount, err = r.u32(); err != nil {
		return out, err
	}
	if out.CacheAdmit, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.SysRAMPct, err = r.u8(); err != nil {
		return out, err
	}
	return out, nil
}

func decodeErrResp(b []byte) *APIError {
	r := newBinReader(b)
	code, err := r.u16()
	if err != nil {
		return &APIError{Code: 500, Message: fmt.Sprintf("malformed error response: %v", err)}
	}
	msg, err := r.str()
	if err != nil {
		return &APIError{Code: code, Message: fmt.Sprintf("malformed error message: %v", err)}
	}
	return &APIError{Code: code, Message: msg}
}

func encodeAuthReq(username, password string) []byte {
	w := newBinWriter(16 + len(username) + len(password))
	w.str(username)
	w.str(password)
	return w.buf
}

func decodeAuthResp(b []byte) (AuthResp, error) {
	r := newBinReader(b)
	nsID, err := r.u32()
	if err != nil {
		return AuthResp{}, err
	}
	perms, err := r.u32()
	if err != nil {
		return AuthResp{}, err
	}
	return AuthResp{NsID: nsID, Perms: perms}, r.finish()
}

func encodeNsCreateReq(req NsCreateReq) []byte {
	w := newBinWriter(64 + len(req.Spec.Name))
	writeNamespaceSpec(w, req.Spec)
	w.u8(uint8(req.ReplicationMode))
	rf := req.ReplicationFactor
	if rf < 1 {
		rf = 1
	}
	w.u8(rf)
	parts := req.DurablePartitions
	if parts < 1 {
		parts = 1
	}
	w.u16(parts)
	return w.buf
}

func encodeNsDropReq(nsID uint32) []byte {
	w := newBinWriter(4)
	w.u32(nsID)
	return w.buf
}

func decodeNsStatsResp(b []byte) (NsStatsResp, error) {
	r := newBinReader(b)
	out, err := readNsStats(r)
	if err != nil {
		return out, err
	}
	return out, r.finish()
}

func decodeNsListResp(b []byte) ([]NsStatsResp, error) {
	r := newBinReader(b)
	n, err := r.count(47)
	if err != nil {
		return nil, err
	}
	out := make([]NsStatsResp, 0, n)
	for range n {
		item, err := readNsStats(r)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, r.finish()
}

func encodeUserGrantReq(username string, password *string, nsID, perms uint32) []byte {
	w := newBinWriter(32 + len(username))
	w.str(username)
	w.optStr(password)
	w.u32(nsID)
	w.u32(perms)
	return w.buf
}

func encodeUserRevokeReq(username string, nsID uint32) []byte {
	w := newBinWriter(16 + len(username))
	w.str(username)
	w.u32(nsID)
	return w.buf
}

func encodeKeyReq(key []byte) []byte {
	w := newBinWriter(4 + len(key))
	w.bytes(key)
	return w.buf
}

func writeSetItem(w *binWriter, item SetItem) {
	w.bytes(item.Key)
	w.bytes(item.Value)
	w.u64(item.TTLMs)
	w.boolVal(item.Pinned)
}

func encodeSetReq(item SetItem) []byte {
	w := newBinWriter(20 + len(item.Key) + len(item.Value))
	writeSetItem(w, item)
	return w.buf
}

func decodeValueResp(b []byte) ([]byte, bool, []byte, error) {
	r := newBinReader(b)
	val, ok, err := r.optBytes()
	if err != nil {
		return nil, false, nil, err
	}
	analyze, _, err := r.optBytes()
	if err != nil {
		return nil, false, nil, err
	}
	return val, ok, analyze, r.finish()
}

func encodeMGetReq(keys [][]byte) []byte {
	w := newBinWriter(4 + len(keys)*16)
	w.u32(uint32(len(keys)))
	for _, k := range keys {
		w.bytes(k)
	}
	return w.buf
}

func decodeMGetResp(b []byte) ([][]byte, []byte, error) {
	r := newBinReader(b)
	n, err := r.count(1)
	if err != nil {
		return nil, nil, err
	}
	vals := make([][]byte, n)
	for i := range n {
		v, ok, err := r.optBytes()
		if err != nil {
			return nil, nil, err
		}
		if ok {
			vals[i] = v
		}
	}
	analyze, _, err := r.optBytes()
	if err != nil {
		return nil, nil, err
	}
	return vals, analyze, r.finish()
}

func encodeMSetReq(items []SetItem) []byte {
	w := newBinWriter(4 + len(items)*32)
	w.u32(uint32(len(items)))
	for _, it := range items {
		writeSetItem(w, it)
	}
	return w.buf
}

func encodeCasReq(key, expected, newVal []byte, ttlMs uint64) []byte {
	w := newBinWriter(24 + len(key) + len(expected) + len(newVal))
	w.bytes(key)
	w.optBytes(expected)
	w.bytes(newVal)
	w.u64(ttlMs)
	return w.buf
}

func decodeBoolResp(b []byte) (bool, []byte, error) {
	if len(b) == 0 {
		return true, nil, nil
	}
	r := newBinReader(b)
	ok, err := r.boolVal()
	if err != nil {
		return false, nil, err
	}
	analyze, _, err := r.optBytes()
	if err != nil {
		return false, nil, err
	}
	return ok, analyze, r.finish()
}

func encodeIncrReq(key []byte, delta int64, ttlMs uint64) []byte {
	w := newBinWriter(20 + len(key))
	w.bytes(key)
	w.i64(delta)
	w.u64(ttlMs)
	return w.buf
}

func decodeIncrResp(b []byte) (int64, []byte, error) {
	r := newBinReader(b)
	v, err := r.i64()
	if err != nil {
		return 0, nil, err
	}
	analyze, _, err := r.optBytes()
	if err != nil {
		return 0, nil, err
	}
	return v, analyze, r.finish()
}

func decodeTTLResp(b []byte) (int64, error) {
	r := newBinReader(b)
	v, err := r.i64()
	if err != nil {
		return 0, err
	}
	return v, r.finish()
}

func encodeTouchReq(key []byte, ttlMs uint64) []byte {
	w := newBinWriter(12 + len(key))
	w.bytes(key)
	w.u64(ttlMs)
	return w.buf
}

func encodeRateLimitReq(key []byte, limit uint32, windowMs uint64, cost uint32) []byte {
	w := newBinWriter(20 + len(key))
	w.bytes(key)
	w.u32(limit)
	w.u64(windowMs)
	w.u32(cost)
	return w.buf
}

func decodeRateLimitResp(b []byte) (RateLimitResp, error) {
	var out RateLimitResp
	var err error
	r := newBinReader(b)
	if out.Allowed, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.Remaining, err = r.u32(); err != nil {
		return out, err
	}
	if out.RetryAfterMs, err = r.u64(); err != nil {
		return out, err
	}
	if out.AnalyzeBytes, _, err = r.optBytes(); err != nil {
		return out, err
	}
	return out, r.finish()
}

func encodeLeaseAcquireReq(key, owner []byte, ttlMs uint64) []byte {
	w := newBinWriter(16 + len(key) + len(owner))
	w.bytes(key)
	w.bytes(owner)
	w.u64(ttlMs)
	return w.buf
}

func encodeLeaseRenewReq(key, owner []byte, fencingToken, ttlMs uint64) []byte {
	w := newBinWriter(24 + len(key) + len(owner))
	w.bytes(key)
	w.bytes(owner)
	w.u64(fencingToken)
	w.u64(ttlMs)
	return w.buf
}

func encodeLeaseReleaseReq(key, owner []byte, fencingToken uint64) []byte {
	w := newBinWriter(16 + len(key) + len(owner))
	w.bytes(key)
	w.bytes(owner)
	w.u64(fencingToken)
	return w.buf
}

func decodeLeaseResp(b []byte) (LeaseResp, error) {
	var out LeaseResp
	var err error
	r := newBinReader(b)
	if out.Acquired, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.FencingToken, err = r.u64(); err != nil {
		return out, err
	}
	if out.AnalyzeBytes, _, err = r.optBytes(); err != nil {
		return out, err
	}
	return out, r.finish()
}

func encodeHGetDelReq(key, field []byte) []byte {
	w := newBinWriter(8 + len(key) + len(field))
	w.bytes(key)
	w.bytes(field)
	return w.buf
}

func encodeHSetReq(key, field, value []byte, ttlMs uint64) []byte {
	w := newBinWriter(20 + len(key) + len(field) + len(value))
	w.bytes(key)
	w.bytes(field)
	w.bytes(value)
	w.u64(ttlMs)
	return w.buf
}

func encodeZAddReq(key []byte, score float64, member []byte, ttlMs uint64) []byte {
	w := newBinWriter(24 + len(key) + len(member))
	w.bytes(key)
	w.f64(score)
	w.bytes(member)
	w.u64(ttlMs)
	return w.buf
}

func encodeZRangeReq(key []byte, start, stop int32) []byte {
	w := newBinWriter(12 + len(key))
	w.bytes(key)
	w.i32(start)
	w.i32(stop)
	return w.buf
}

func encodeZRemReq(key, member []byte) []byte {
	w := newBinWriter(8 + len(key) + len(member))
	w.bytes(key)
	w.bytes(member)
	return w.buf
}

func decodeZRangeResp(b []byte) ([]ZRangeItem, []byte, error) {
	r := newBinReader(b)
	n, err := r.count(12)
	if err != nil {
		return nil, nil, err
	}
	items := make([]ZRangeItem, 0, n)
	for range n {
		m, err := r.bytes()
		if err != nil {
			return nil, nil, err
		}
		sc, err := r.f64()
		if err != nil {
			return nil, nil, err
		}
		items = append(items, ZRangeItem{Member: m, Score: sc})
	}
	analyze, _, err := r.optBytes()
	if err != nil {
		return nil, nil, err
	}
	return items, analyze, r.finish()
}

func encodeBitSetReq(key []byte, bitOffset uint64, value bool, ttlMs uint64, pinned bool) []byte {
	w := newBinWriter(24 + len(key))
	w.bytes(key)
	w.u64(bitOffset)
	w.boolVal(value)
	w.u64(ttlMs)
	w.boolVal(pinned)
	return w.buf
}

func encodeBitGetReq(key []byte, bitOffset uint64) []byte {
	w := newBinWriter(12 + len(key))
	w.bytes(key)
	w.u64(bitOffset)
	return w.buf
}

func encodeBitCountReq(key []byte, startByte, endByte int64) []byte {
	w := newBinWriter(20 + len(key))
	w.bytes(key)
	w.i64(startByte)
	w.i64(endByte)
	return w.buf
}

func decodeBitCountResp(b []byte) (uint64, []byte, error) {
	r := newBinReader(b)
	c, err := r.u64()
	if err != nil {
		return 0, nil, err
	}
	analyze, _, err := r.optBytes()
	if err != nil {
		return 0, nil, err
	}
	return c, analyze, r.finish()
}

func encodeBitPosReq(key []byte, bit bool, startByte, endByte int64) []byte {
	w := newBinWriter(24 + len(key))
	w.bytes(key)
	w.boolVal(bit)
	w.i64(startByte)
	w.i64(endByte)
	return w.buf
}

func decodeBitPosResp(b []byte) (int64, []byte, error) {
	r := newBinReader(b)
	pos, err := r.i64()
	if err != nil {
		return -1, nil, err
	}
	analyze, _, err := r.optBytes()
	if err != nil {
		return -1, nil, err
	}
	return pos, analyze, r.finish()
}

func encodeBitMaskReq(req BitMaskReq) []byte {
	w := newBinWriter(24 + len(req.Key) + len(req.Mask))
	w.bytes(req.Key)
	w.u32(req.ByteOffset)
	w.u8(uint8(req.Op))
	w.bytes(req.Mask)
	w.u64(req.TTLMs)
	w.boolVal(req.Pinned)
	return w.buf
}

func decodeBitMaskResp(b []byte) (BitMaskResp, error) {
	var out BitMaskResp
	var err error
	r := newBinReader(b)
	if out.Previous, err = r.bytes(); err != nil {
		return out, err
	}
	if out.Current, err = r.bytes(); err != nil {
		return out, err
	}
	if out.Popcount, err = r.u64(); err != nil {
		return out, err
	}
	if out.AnalyzeBytes, _, err = r.optBytes(); err != nil {
		return out, err
	}
	return out, r.finish()
}

func encodeBitOpReq(req BitOpReq) []byte {
	w := newBinWriter(24 + len(req.DstKey) + len(req.SrcKeys)*16)
	w.u8(uint8(req.Op))
	w.bytes(req.DstKey)
	w.u32(uint32(len(req.SrcKeys)))
	for _, k := range req.SrcKeys {
		w.bytes(k)
	}
	w.u64(req.TTLMs)
	w.boolVal(req.Pinned)
	return w.buf
}

func decodeBitOpResp(b []byte) (BitOpResp, error) {
	var out BitOpResp
	var err error
	r := newBinReader(b)
	if out.ByteLen, err = r.u64(); err != nil {
		return out, err
	}
	if out.Popcount, err = r.u64(); err != nil {
		return out, err
	}
	if out.AnalyzeBytes, _, err = r.optBytes(); err != nil {
		return out, err
	}
	return out, r.finish()
}

func encodeQEnqueueReq(req QEnqueueReq) []byte {
	w := newBinWriter(32 + len(req.Queue) + len(req.DedupKey) + len(req.Payload))
	w.str(req.Queue)
	w.optBytes(req.DedupKey)
	w.u8(uint8(req.Priority))
	w.u64(req.DelayMs)
	w.u16(req.MaxRetries)
	w.bytes(req.Payload)
	return w.buf
}

func decodeQEnqueueResp(b []byte) (QEnqueueResp, error) {
	var out QEnqueueResp
	var err error
	r := newBinReader(b)
	if out.JobID, err = r.u64(); err != nil {
		return out, err
	}
	if out.DedupCacheHit, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.CachedResult, _, err = r.optBytes(); err != nil {
		return out, err
	}
	if out.AnalyzeBytes, _, err = r.optBytes(); err != nil {
		return out, err
	}
	return out, r.finish()
}

func encodeQLeaseJobReq(queue string, visibilityMs uint64) []byte {
	w := newBinWriter(12 + len(queue))
	w.str(queue)
	w.u64(visibilityMs)
	return w.buf
}

func decodeQLeaseJobResp(b []byte) (QLeaseJobResp, error) {
	var out QLeaseJobResp
	var err error
	r := newBinReader(b)
	if out.JobID, out.HasJob, err = r.optU64(); err != nil {
		return out, err
	}
	if out.FencingToken, err = r.u64(); err != nil {
		return out, err
	}
	if out.Attempts, err = r.u16(); err != nil {
		return out, err
	}
	if out.DedupKey, _, err = r.optBytes(); err != nil {
		return out, err
	}
	if out.Payload, err = r.bytes(); err != nil {
		return out, err
	}
	if out.AnalyzeBytes, _, err = r.optBytes(); err != nil {
		return out, err
	}
	return out, r.finish()
}

func encodeQAckReq(req QAckReq) []byte {
	w := newBinWriter(32 + len(req.Queue) + len(req.Result))
	w.str(req.Queue)
	w.u64(req.JobID)
	w.u64(req.FencingToken)
	w.optBytes(req.Result)
	w.u64(req.ResultTTLMs)
	return w.buf
}

func decodeQAckResp(b []byte) (QAckResp, error) {
	var out QAckResp
	var err error
	r := newBinReader(b)
	if out.OK, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.CacheSkippedPressure, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.AnalyzeBytes, _, err = r.optBytes(); err != nil {
		return out, err
	}
	return out, r.finish()
}

func encodeQNackReq(queue string, jobID, fencingToken, requeueDelayMs uint64) []byte {
	w := newBinWriter(28 + len(queue))
	w.str(queue)
	w.u64(jobID)
	w.u64(fencingToken)
	w.u64(requeueDelayMs)
	return w.buf
}

func encodeQDlqPeekReq(queue string, limit uint32) []byte {
	w := newBinWriter(8 + len(queue))
	w.str(queue)
	w.u32(limit)
	return w.buf
}

func decodeQDlqPeekResp(b []byte) ([]QDlqItem, error) {
	r := newBinReader(b)
	n, err := r.count(14)
	if err != nil {
		return nil, err
	}
	items := make([]QDlqItem, 0, n)
	for range n {
		id, err := r.u64()
		if err != nil {
			return nil, err
		}
		att, err := r.u16()
		if err != nil {
			return nil, err
		}
		p, err := r.bytes()
		if err != nil {
			return nil, err
		}
		items = append(items, QDlqItem{JobID: id, Attempts: att, Payload: p})
	}
	return items, r.finish()
}

func encodeQDlqRequeueReq(queue string, jobID uint64) []byte {
	w := newBinWriter(12 + len(queue))
	w.str(queue)
	w.u64(jobID)
	return w.buf
}

func encodeQStatsReq(queue string) []byte {
	w := newBinWriter(4 + len(queue))
	w.str(queue)
	return w.buf
}

func decodeQStatsResp(b []byte) (QStatsResp, error) {
	var out QStatsResp
	var err error
	r := newBinReader(b)
	if out.ReadyHigh, err = r.u64(); err != nil {
		return out, err
	}
	if out.ReadyNormal, err = r.u64(); err != nil {
		return out, err
	}
	if out.ReadyLow, err = r.u64(); err != nil {
		return out, err
	}
	if out.Delayed, err = r.u64(); err != nil {
		return out, err
	}
	if out.Inflight, err = r.u64(); err != nil {
		return out, err
	}
	if out.DLQ, err = r.u64(); err != nil {
		return out, err
	}
	if out.QueueRAMUsed, err = r.u64(); err != nil {
		return out, err
	}
	if out.QueueRAMLimit, err = r.u64(); err != nil {
		return out, err
	}
	return out, r.finish()
}

func decodeClusterStatusResp(b []byte) (ClusterStatusResp, error) {
	var out ClusterStatusResp
	var err error
	r := newBinReader(b)
	if out.ClusterEnabled, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.NodeID, err = r.u32(); err != nil {
		return out, err
	}
	if out.RaftRole, err = r.str(); err != nil {
		return out, err
	}
	if out.RaftTerm, err = r.u64(); err != nil {
		return out, err
	}
	if out.LeaderID, out.HasLeader, err = r.optU32(); err != nil {
		return out, err
	}
	if out.TopologyEpoch, err = r.u64(); err != nil {
		return out, err
	}
	nNodes, err := r.count(15)
	if err != nil {
		return out, err
	}
	out.Nodes = make([]ClusterNodeStatus, 0, nNodes)
	for range nNodes {
		var n ClusterNodeStatus
		if n.NodeID, err = r.u32(); err != nil {
			return out, err
		}
		if n.ClientAddr, err = r.str(); err != nil {
			return out, err
		}
		if n.PeerAddr, err = r.str(); err != nil {
			return out, err
		}
		if n.CoreCount, err = r.u16(); err != nil {
			return out, err
		}
		if n.Alive, err = r.boolVal(); err != nil {
			return out, err
		}
		out.Nodes = append(out.Nodes, n)
	}
	nGroups, err := r.count(24)
	if err != nil {
		return out, err
	}
	out.DurableGroups = make([]ClusterDurableGroupStatus, 0, nGroups)
	for range nGroups {
		var g ClusterDurableGroupStatus
		if g.NsID, err = r.u32(); err != nil {
			return out, err
		}
		if g.PartitionID, err = r.u16(); err != nil {
			return out, err
		}
		if g.TermEpoch, err = r.u64(); err != nil {
			return out, err
		}
		if g.PrimaryNode, err = r.u32(); err != nil {
			return out, err
		}
		rc, err := r.count(4)
		if err != nil {
			return out, err
		}
		g.ReplicaNodes = make([]uint32, 0, rc)
		for range rc {
			rid, err := r.u32()
			if err != nil {
				return out, err
			}
			g.ReplicaNodes = append(g.ReplicaNodes, rid)
		}
		rm, err := r.u8()
		if err != nil {
			return out, err
		}
		g.ReplicationMode = ReplicationMode(rm)
		if g.ReplicationFactor, err = r.u8(); err != nil {
			return out, err
		}
		out.DurableGroups = append(out.DurableGroups, g)
	}
	return out, r.finish()
}

func decodeClusterSlotsResp(b []byte) (ClusterSlotsResp, error) {
	var out ClusterSlotsResp
	var err error
	r := newBinReader(b)
	if out.TopologyEpoch, err = r.u64(); err != nil {
		return out, err
	}
	sc, err := r.count(4)
	if err != nil {
		return out, err
	}
	out.SlotOwners = make([]uint32, sc)
	for i := range sc {
		if out.SlotOwners[i], err = r.u32(); err != nil {
			return out, err
		}
	}
	nc, err := r.count(9)
	if err != nil {
		return out, err
	}
	out.Nodes = make([]ClusterNodeEndpoint, 0, nc)
	for range nc {
		var n ClusterNodeEndpoint
		if n.NodeID, err = r.u32(); err != nil {
			return out, err
		}
		if n.ClientAddr, err = r.str(); err != nil {
			return out, err
		}
		if n.Alive, err = r.boolVal(); err != nil {
			return out, err
		}
		out.Nodes = append(out.Nodes, n)
	}
	if r.rem() > 0 {
		dc, err := r.count(16)
		if err != nil {
			return out, err
		}
		out.DurableRoutes = make([]DurablePartitionRoute, 0, dc)
		for range dc {
			var dr DurablePartitionRoute
			if dr.NsID, err = r.u32(); err != nil {
				return out, err
			}
			if dr.PartitionID, err = r.u16(); err != nil {
				return out, err
			}
			tp, err := r.u16()
			if err != nil {
				return out, err
			}
			if tp < 1 {
				tp = 1
			}
			dr.TotalPartitions = tp
			if dr.PrimaryNode, err = r.u32(); err != nil {
				return out, err
			}
			rc, err := r.count(4)
			if err != nil {
				return out, err
			}
			dr.ReplicaNodes = make([]uint32, 0, rc)
			for range rc {
				rid, err := r.u32()
				if err != nil {
					return out, err
				}
				dr.ReplicaNodes = append(dr.ReplicaNodes, rid)
			}
			out.DurableRoutes = append(out.DurableRoutes, dr)
		}
	}
	return out, r.finish()
}
