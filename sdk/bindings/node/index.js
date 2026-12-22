"use strict";

const net = require("net");

const MTR1_MAGIC = Buffer.from("MTR1", "ascii");
const MTR1_VERSION = 1;
const MTR1_HEADER_LEN = 32;
const MTR1_MAX_FRAME_LEN = 4 * 1024 * 1024;

const FLAG_ZSTD = 1 << 0;
const FLAG_ANALYZE = 1 << 1;
const FLAG_PERF = 1 << 2;
const FLAG_CRC32C = 1 << 3;
const FLAG_CHUNK_MORE = 1 << 4;
const FLAG_CHUNK_END = 1 << 5;
const FLAG_CHUNK_ABORT = 1 << 6;
const CHUNK_FLAGS_MASK = FLAG_CHUNK_MORE | FLAG_CHUNK_END | FLAG_CHUNK_ABORT;

const Op = Object.freeze({
  AUTH: 0x0001,
  PING: 0x0002,
  PONG: 0x0003,
  OK: 0x0004,
  ERR: 0x0005,
  GET: 0x0020,
  SET: 0x0021,
  MGET: 0x0022,
  MSET: 0x0023,
  DEL: 0x0024,
  CAS: 0x0025,
  INCR: 0x0026,
  TTL: 0x0027,
  TOUCH: 0x0028,
  RATE_LIMIT: 0x0030,
  LEASE_ACQUIRE: 0x0031,
  LEASE_RENEW: 0x0032,
  LEASE_RELEASE: 0x0033,
  HGET: 0x0034,
  HSET: 0x0035,
  HDEL: 0x0036,
  ZADD: 0x0037,
  ZRANGE: 0x0038,
  ZREM: 0x0039,
  BIT_SET: 0x003a,
  BIT_GET: 0x003b,
  BIT_COUNT: 0x003c,
  BIT_POS: 0x003d,
  BIT_MASK: 0x003e,
  BIT_OP: 0x003f,
  Q_ENQUEUE: 0x0040,
  Q_LEASE_JOB: 0x0041,
  Q_ACK: 0x0042,
  Q_NACK: 0x0043,
  Q_DLQ_PEEK: 0x0044,
  Q_DLQ_REQUEUE: 0x0045,
  Q_STATS: 0x0046,
});

const Priority = Object.freeze({ HIGH: 0, NORMAL: 1, LOW: 2 });
const BitOp = Object.freeze({ AND: 0, OR: 1, XOR: 2, NOT: 3, ANDNOT: 4 });

const CRC32C_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let crc = i;
    for (let j = 0; j < 8; j++) {
      crc = (crc & 1) !== 0 ? (crc >>> 1) ^ 0x82f63b78 : crc >>> 1;
    }
    table[i] = crc >>> 0;
  }
  return table;
})();

function crc32c(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32C_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (~crc) >>> 0;
}

function toBuf(v) {
  if (Buffer.isBuffer(v)) return v;
  if (v instanceof Uint8Array) return Buffer.from(v.buffer, v.byteOffset, v.byteLength);
  return Buffer.from(String(v), "utf8");
}

class MetatronError extends Error {
  constructor(code, message) {
    super(`metatron(${code}): ${message}`);
    this.name = "MetatronError";
    this.code = code;
  }
}

class BinWriter {
  constructor() {
    this.parts = [];
    this.total = 0;
  }
  u8(v) {
    const b = Buffer.allocUnsafe(1);
    b.writeUInt8(v, 0);
    this.parts.push(b);
    this.total += 1;
  }
  bool(v) {
    this.u8(v ? 1 : 0);
  }
  u16(v) {
    const b = Buffer.allocUnsafe(2);
    b.writeUInt16LE(v, 0);
    this.parts.push(b);
    this.total += 2;
  }
  u32(v) {
    const b = Buffer.allocUnsafe(4);
    b.writeUInt32LE(v >>> 0, 0);
    this.parts.push(b);
    this.total += 4;
  }
  i32(v) {
    const b = Buffer.allocUnsafe(4);
    b.writeInt32LE(v, 0);
    this.parts.push(b);
    this.total += 4;
  }
  u64(v) {
    const b = Buffer.allocUnsafe(8);
    b.writeBigUInt64LE(BigInt(v), 0);
    this.parts.push(b);
    this.total += 8;
  }
  i64(v) {
    const b = Buffer.allocUnsafe(8);
    b.writeBigInt64LE(BigInt(v), 0);
    this.parts.push(b);
    this.total += 8;
  }
  f64(v) {
    const b = Buffer.allocUnsafe(8);
    b.writeDoubleLE(v, 0);
    this.parts.push(b);
    this.total += 8;
  }
  bytes(v) {
    const b = toBuf(v);
    this.u32(b.length);
    this.parts.push(b);
    this.total += b.length;
  }
  str(s) {
    this.bytes(Buffer.from(String(s), "utf8"));
  }
  optBytes(v) {
    if (v === null || v === undefined) {
      this.u8(0);
    } else {
      this.u8(1);
      this.bytes(v);
    }
  }
  finish() {
    if (this.total > MTR1_MAX_FRAME_LEN) {
      throw new MetatronError(400, `encoded payload ${this.total} exceeds max ${MTR1_MAX_FRAME_LEN}`);
    }
    return Buffer.concat(this.parts, this.total);
  }
}

class BinReader {
  constructor(buf) {
    if (buf.length > MTR1_MAX_FRAME_LEN) {
      throw new MetatronError(400, `payload ${buf.length} exceeds max ${MTR1_MAX_FRAME_LEN}`);
    }
    this.buf = buf;
    this.pos = 0;
  }
  remaining() {
    return this.buf.length - this.pos;
  }
  take(n) {
    if (n > this.remaining()) {
      throw new MetatronError(400, `truncated payload: need ${n}, have ${this.remaining()}`);
    }
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
  u8() {
    return this.take(1).readUInt8(0);
  }
  bool() {
    const b = this.u8();
    if (b === 0) return false;
    if (b === 1) return true;
    throw new MetatronError(400, `invalid bool byte: ${b}`);
  }
  u16() {
    return this.take(2).readUInt16LE(0);
  }
  u32() {
    return this.take(4).readUInt32LE(0);
  }
  u64() {
    return this.take(8).readBigUInt64LE(0);
  }
  i64() {
    return this.take(8).readBigInt64LE(0);
  }
  f64() {
    return this.take(8).readDoubleLE(0);
  }
  bytes() {
    const len = this.u32();
    return Buffer.from(this.take(len));
  }
  str() {
    return this.bytes().toString("utf8");
  }
  optBytes() {
    const tag = this.u8();
    if (tag === 0) return null;
    if (tag === 1) return this.bytes();
    throw new MetatronError(400, `invalid option tag: ${tag}`);
  }
  optU64() {
    const tag = this.u8();
    if (tag === 0) return null;
    if (tag === 1) return this.u64();
    throw new MetatronError(400, `invalid option tag: ${tag}`);
  }
  finish() {
    if (this.remaining() !== 0) {
      throw new MetatronError(400, `unexpected ${this.remaining()} trailing bytes`);
    }
  }
}

function encodeFrame(opcode, flags, reqId, nsId, payload, chunkSeq = 0) {
  if (payload.length > MTR1_MAX_FRAME_LEN) {
    throw new MetatronError(400, `frame payload ${payload.length} exceeds max ${MTR1_MAX_FRAME_LEN}`);
  }
  const hdr = Buffer.allocUnsafe(MTR1_HEADER_LEN);
  MTR1_MAGIC.copy(hdr, 0);
  hdr.writeUInt16LE(MTR1_VERSION, 4);
  hdr.writeUInt16LE(opcode, 6);
  hdr.writeUInt32LE(flags >>> 0, 8);
  hdr.writeUInt32LE(reqId >>> 0, 12);
  hdr.writeUInt32LE(nsId >>> 0, 16);
  hdr.writeUInt32LE(payload.length >>> 0, 20);
  hdr.writeUInt32LE((flags & FLAG_CRC32C) !== 0 ? crc32c(payload) : 0, 24);
  hdr.writeUInt32LE(chunkSeq >>> 0, 28);
  return Buffer.concat([hdr, payload], MTR1_HEADER_LEN + payload.length);
}

function decodeHeader(buf) {
  if (!buf.subarray(0, 4).equals(MTR1_MAGIC)) {
    throw new MetatronError(400, "invalid MTR1 frame magic");
  }
  const version = buf.readUInt16LE(4);
  if (version !== MTR1_VERSION) {
    throw new MetatronError(400, `unsupported MTR1 version: ${version}`);
  }
  const opcode = buf.readUInt16LE(6);
  const flags = buf.readUInt32LE(8);
  const chunkBits = flags & CHUNK_FLAGS_MASK;
  if (chunkBits !== 0 && chunkBits !== FLAG_CHUNK_MORE && chunkBits !== FLAG_CHUNK_END && chunkBits !== FLAG_CHUNK_ABORT) {
    throw new MetatronError(400, "mutually exclusive chunk flags set");
  }
  const reqId = buf.readUInt32LE(12);
  const nsId = buf.readUInt32LE(16);
  const payloadLen = buf.readUInt32LE(20);
  if (payloadLen > MTR1_MAX_FRAME_LEN) {
    throw new MetatronError(400, `frame payload_len ${payloadLen} exceeds max ${MTR1_MAX_FRAME_LEN}`);
  }
  const checksum = buf.readUInt32LE(24);
  const chunkSeq = buf.readUInt32LE(28);
  return { opcode, flags, reqId, nsId, payloadLen, crc32c: checksum, chunkSeq };
}

class MetatronClient {
  constructor(socket) {
    this._socket = socket;
    this._buf = Buffer.alloc(0);
    this._waiters = [];
    this._closedErr = null;
    this.nsId = 0;
    this.perms = 0;
    this._nextReqId = 1;
    this._analyze = false;
    this._perf = false;
    this._crc32c = true;
    this._lastAnalyze = null;

    socket.setNoDelay(true);
    socket.on("data", (chunk) => {
      this._buf = this._buf.length === 0 ? chunk : Buffer.concat([this._buf, chunk]);
      this._drain();
    });
    socket.on("error", (err) => this._failAll(err));
    socket.on("close", () => this._failAll(new MetatronError(500, "connection closed")));
  }

  static connect(host, port) {
    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host, port });
      const onErr = (err) => reject(err);
      sock.once("error", onErr);
      sock.once("connect", () => {
        sock.removeListener("error", onErr);
        resolve(new MetatronClient(sock));
      });
    });
  }

  close() {
    this._socket.destroy();
  }

  setAnalyze(enabled) {
    this._analyze = Boolean(enabled);
  }

  setPerf(enabled) {
    this._perf = Boolean(enabled);
  }

  lastAnalyze() {
    return this._lastAnalyze;
  }

  _failAll(err) {
    if (!this._closedErr) this._closedErr = err;
    while (this._waiters.length > 0) {
      this._waiters.shift().reject(err);
    }
  }

  _drain() {
    while (this._waiters.length > 0 && this._buf.length >= this._waiters[0].need) {
      const w = this._waiters.shift();
      const slice = Buffer.from(this._buf.subarray(0, w.need));
      this._buf = this._buf.subarray(w.need);
      w.resolve(slice);
    }
  }

  _readExact(n) {
    if (n === 0) return Promise.resolve(Buffer.alloc(0));
    if (this._buf.length >= n) {
      const slice = Buffer.from(this._buf.subarray(0, n));
      this._buf = this._buf.subarray(n);
      return Promise.resolve(slice);
    }
    if (this._closedErr) return Promise.reject(this._closedErr);
    return new Promise((resolve, reject) => {
      this._waiters.push({ need: n, resolve, reject });
    });
  }

  async _readFrame() {
    const hdrBuf = await this._readExact(MTR1_HEADER_LEN);
    const header = decodeHeader(hdrBuf);
    if ((header.flags & FLAG_ZSTD) !== 0) {
      throw new MetatronError(400, "FLAG_ZSTD is not supported in node sdk");
    }
    const payload = await this._readExact(header.payloadLen);
    if ((header.flags & FLAG_CRC32C) !== 0) {
      const actual = crc32c(payload);
      if (actual !== header.crc32c) {
        throw new MetatronError(500, `crc32c mismatch: expected ${header.crc32c}, got ${actual}`);
      }
    }
    return { header, payload };
  }

  _allocReqId() {
    const id = this._nextReqId;
    this._nextReqId = (id + 1) >>> 0;
    if (this._nextReqId === 0) this._nextReqId = 1;
    return id;
  }

  _defaultFlags() {
    let f = 0;
    if (this._crc32c) f |= FLAG_CRC32C;
    if (this._analyze) f |= FLAG_ANALYZE;
    if (this._perf) f |= FLAG_PERF;
    return f;
  }

  async _request(op, payload, nsOverride = null, flagsOverride = null) {
    const nsId = nsOverride === null ? this.nsId : nsOverride;
    const flags = flagsOverride === null ? this._defaultFlags() : flagsOverride;
    const reqId = this._allocReqId();

    if (payload.length <= MTR1_MAX_FRAME_LEN) {
      this._socket.write(encodeFrame(op, flags, reqId, nsId, payload, 0));
    } else {
      const total = Math.ceil(payload.length / MTR1_MAX_FRAME_LEN);
      for (let seq = 0; seq < total; seq++) {
        const start = seq * MTR1_MAX_FRAME_LEN;
        const part = payload.subarray(start, Math.min(start + MTR1_MAX_FRAME_LEN, payload.length));
        const cflag = seq + 1 === total ? FLAG_CHUNK_END : FLAG_CHUNK_MORE;
        this._socket.write(encodeFrame(op, flags | cflag, reqId, nsId, part, seq));
      }
    }

    let expectedSeq = 0;
    let active = false;
    let firstHeader = null;
    const parts = [];
    while (true) {
      const frame = await this._readFrame();
      if (frame.header.reqId !== reqId) {
        throw new MetatronError(400, `req_id mismatch: expected ${reqId}, got ${frame.header.reqId}`);
      }
      const cflag = frame.header.flags & CHUNK_FLAGS_MASK;
      if (cflag === 0) {
        if (active || frame.header.chunkSeq !== 0) {
          throw new MetatronError(400, "invalid unchunked frame");
        }
        return this._checkResponse(frame);
      }
      if (frame.header.chunkSeq !== expectedSeq) {
        throw new MetatronError(400, `chunk_seq mismatch: expected ${expectedSeq}, got ${frame.header.chunkSeq}`);
      }
      if (cflag === FLAG_CHUNK_MORE) {
        if (!firstHeader) firstHeader = frame.header;
        parts.push(frame.payload);
        expectedSeq++;
        active = true;
      } else if (cflag === FLAG_CHUNK_END) {
        parts.push(frame.payload);
        const header = firstHeader || frame.header;
        return this._checkResponse({ header, payload: Buffer.concat(parts) });
      } else if (cflag === FLAG_CHUNK_ABORT) {
        throw new MetatronError(400, "peer aborted chunked MTR1 stream");
      }
    }
  }

  _checkResponse(frame) {
    if (frame.header.opcode === Op.ERR) {
      const r = new BinReader(frame.payload);
      const code = r.u16();
      const message = r.str();
      r.finish();
      throw new MetatronError(code, message);
    }
    return frame;
  }

  _decodeBoolOrOk(payload) {
    if (payload.length === 0) return true;
    const r = new BinReader(payload);
    const ok = r.bool();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return ok;
  }

  async auth(nsId, username, password) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.str(username);
    w.str(password);
    const resp = await this._request(Op.AUTH, w.finish(), nsId, this._crc32c ? FLAG_CRC32C : 0);
    const r = new BinReader(resp.payload);
    const respNs = r.u32();
    const perms = r.u32();
    r.finish();
    if (nsId !== 0 && respNs !== nsId) {
      throw new MetatronError(400, `auth namespace mismatch: requested ${nsId}, got ${respNs}`);
    }
    this.nsId = respNs;
    this.perms = perms;
    return { nsId: respNs, perms };
  }

  async ping() {
    this._lastAnalyze = null;
    const resp = await this._request(Op.PING, Buffer.alloc(0));
    if (resp.header.opcode !== Op.PONG && resp.header.opcode !== Op.OK) {
      throw new MetatronError(400, `unexpected ping opcode: ${resp.header.opcode}`);
    }
    if ((resp.header.flags & (FLAG_ANALYZE | FLAG_PERF)) !== 0 && resp.payload.length > 0) {
      this._lastAnalyze = resp.payload;
    }
  }

  async set(key, value, ttlMs = 0, pinned = false) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.bytes(value);
    w.u64(ttlMs);
    w.bool(pinned);
    const resp = await this._request(Op.SET, w.finish());
    return this._decodeBoolOrOk(resp.payload);
  }

  async get(key) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    const resp = await this._request(Op.GET, w.finish());
    const r = new BinReader(resp.payload);
    const value = r.optBytes();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return value;
  }

  async del(key) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    const resp = await this._request(Op.DEL, w.finish());
    return this._decodeBoolOrOk(resp.payload);
  }

  async cas(key, expected, newValue, ttlMs = 0) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.optBytes(expected);
    w.bytes(newValue);
    w.u64(ttlMs);
    const resp = await this._request(Op.CAS, w.finish());
    const r = new BinReader(resp.payload);
    const swapped = r.bool();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return swapped;
  }

  async incr(key, delta, ttlMs = 0) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.i64(delta);
    w.u64(ttlMs);
    const resp = await this._request(Op.INCR, w.finish());
    const r = new BinReader(resp.payload);
    const value = r.i64();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return value;
  }

  async rateLimit(key, limit, windowMs, cost = 1) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.u32(limit);
    w.u64(windowMs);
    w.u32(cost);
    const resp = await this._request(Op.RATE_LIMIT, w.finish());
    const r = new BinReader(resp.payload);
    const allowed = r.bool();
    const remaining = r.u32();
    const retryAfterMs = r.u64();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return { allowed, remaining, retryAfterMs };
  }

  async leaseAcquire(key, owner, ttlMs) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.bytes(owner);
    w.u64(ttlMs);
    const resp = await this._request(Op.LEASE_ACQUIRE, w.finish());
    const r = new BinReader(resp.payload);
    const acquired = r.bool();
    const fencingToken = r.u64();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return { acquired, fencingToken };
  }

  async leaseRenew(key, owner, fencingToken, ttlMs) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.bytes(owner);
    w.u64(fencingToken);
    w.u64(ttlMs);
    const resp = await this._request(Op.LEASE_RENEW, w.finish());
    const r = new BinReader(resp.payload);
    const acquired = r.bool();
    const token = r.u64();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return { acquired, fencingToken: token };
  }

  async leaseRelease(key, owner, fencingToken) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.bytes(owner);
    w.u64(fencingToken);
    const resp = await this._request(Op.LEASE_RELEASE, w.finish());
    return this._decodeBoolOrOk(resp.payload);
  }

  async qEnqueue(queue, payload, opts = {}) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.str(queue);
    w.optBytes(opts.dedupKey ?? null);
    w.u8(opts.priority ?? Priority.NORMAL);
    w.u64(opts.delayMs ?? 0);
    w.u16(opts.maxRetries ?? 3);
    w.bytes(payload);
    const resp = await this._request(Op.Q_ENQUEUE, w.finish());
    const r = new BinReader(resp.payload);
    const jobId = r.u64();
    const dedupCacheHit = r.bool();
    const cachedResult = r.optBytes();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return { jobId, dedupCacheHit, cachedResult };
  }

  async qLeaseJob(queue, visibilityMs = 30000) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.str(queue);
    w.u64(visibilityMs);
    const resp = await this._request(Op.Q_LEASE_JOB, w.finish());
    const r = new BinReader(resp.payload);
    const jobId = r.optU64();
    const fencingToken = r.u64();
    const attempts = r.u16();
    const dedupKey = r.optBytes();
    const payload = r.bytes();
    this._lastAnalyze = r.optBytes();
    r.finish();
    if (jobId === null) return null;
    return { jobId, fencingToken, attempts, dedupKey, payload };
  }

  async qAck(queue, jobId, fencingToken, result = null, resultTtlMs = 0) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.str(queue);
    w.u64(jobId);
    w.u64(fencingToken);
    w.optBytes(result);
    w.u64(resultTtlMs);
    const resp = await this._request(Op.Q_ACK, w.finish());
    const r = new BinReader(resp.payload);
    const ok = r.bool();
    const cacheSkippedPressure = r.bool();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return { ok, cacheSkippedPressure };
  }

  async qNack(queue, jobId, fencingToken, requeueDelayMs = 0) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.str(queue);
    w.u64(jobId);
    w.u64(fencingToken);
    w.u64(requeueDelayMs);
    const resp = await this._request(Op.Q_NACK, w.finish());
    return this._decodeBoolOrOk(resp.payload);
  }

  async bitSet(key, bitOffset, value, ttlMs = 0, pinned = false) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.u64(bitOffset);
    w.bool(value);
    w.u64(ttlMs);
    w.bool(pinned);
    const resp = await this._request(Op.BIT_SET, w.finish());
    return this._decodeBoolOrOk(resp.payload);
  }

  async bitGet(key, bitOffset) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.u64(bitOffset);
    const resp = await this._request(Op.BIT_GET, w.finish());
    return this._decodeBoolOrOk(resp.payload);
  }

  async bitCount(key, startByte = 0, endByte = -1) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.i64(startByte);
    w.i64(endByte);
    const resp = await this._request(Op.BIT_COUNT, w.finish());
    const r = new BinReader(resp.payload);
    const count = r.u64();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return count;
  }

  async bitPos(key, bit, startByte = 0, endByte = -1) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.bool(bit);
    w.i64(startByte);
    w.i64(endByte);
    const resp = await this._request(Op.BIT_POS, w.finish());
    const r = new BinReader(resp.payload);
    const pos = r.i64();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return pos < 0n ? null : pos;
  }

  async bitMask(key, byteOffset, op, mask, ttlMs = 0, pinned = false) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.bytes(key);
    w.u32(byteOffset);
    w.u8(op);
    w.bytes(mask);
    w.u64(ttlMs);
    w.bool(pinned);
    const resp = await this._request(Op.BIT_MASK, w.finish());
    const r = new BinReader(resp.payload);
    const previous = r.bytes();
    const current = r.bytes();
    const popcount = r.u64();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return { previous, current, popcount };
  }

  async bitOp(op, dstKey, srcKeys, ttlMs = 0, pinned = false) {
    this._lastAnalyze = null;
    const w = new BinWriter();
    w.u8(op);
    w.bytes(dstKey);
    w.u32(srcKeys.length);
    for (const k of srcKeys) {
      w.bytes(k);
    }
    w.u64(ttlMs);
    w.bool(pinned);
    const resp = await this._request(Op.BIT_OP, w.finish());
    const r = new BinReader(resp.payload);
    const byteLen = r.u64();
    const popcount = r.u64();
    this._lastAnalyze = r.optBytes();
    r.finish();
    return { byteLen, popcount };
  }
}

module.exports = {
  MetatronClient,
  MetatronError,
  Op,
  Priority,
  BitOp,
  MTR1_HEADER_LEN,
  MTR1_MAX_FRAME_LEN,
  FLAG_ANALYZE,
  FLAG_PERF,
  FLAG_CRC32C,
  FLAG_CHUNK_MORE,
  FLAG_CHUNK_END,
  FLAG_CHUNK_ABORT,
  crc32c,
  encodeFrame,
  decodeHeader,
};
