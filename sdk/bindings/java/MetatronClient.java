import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.zip.CRC32C;

public final class MetatronClient implements AutoCloseable {
    public static final int MTR1_VERSION = 1;
    public static final int MTR1_HEADER_LEN = 32;
    public static final int MTR1_MAX_FRAME_LEN = 4 * 1024 * 1024;

    public static final int FLAG_ZSTD = 1 << 0;
    public static final int FLAG_ANALYZE = 1 << 1;
    public static final int FLAG_PERF = 1 << 2;
    public static final int FLAG_CRC32C = 1 << 3;
    public static final int FLAG_CHUNK_MORE = 1 << 4;
    public static final int FLAG_CHUNK_END = 1 << 5;
    public static final int FLAG_CHUNK_ABORT = 1 << 6;
    private static final int CHUNK_FLAGS_MASK = FLAG_CHUNK_MORE | FLAG_CHUNK_END | FLAG_CHUNK_ABORT;

    public static final short OP_AUTH = 0x0001;
    public static final short OP_PING = 0x0002;
    public static final short OP_PONG = 0x0003;
    public static final short OP_OK = 0x0004;
    public static final short OP_ERR = 0x0005;
    public static final short OP_GET = 0x0020;
    public static final short OP_SET = 0x0021;
    public static final short OP_DEL = 0x0024;
    public static final short OP_CAS = 0x0025;
    public static final short OP_INCR = 0x0026;
    public static final short OP_TTL = 0x0027;
    public static final short OP_TOUCH = 0x0028;
    public static final short OP_RATE_LIMIT = 0x0030;
    public static final short OP_LEASE_ACQUIRE = 0x0031;
    public static final short OP_LEASE_RENEW = 0x0032;
    public static final short OP_LEASE_RELEASE = 0x0033;
    public static final short OP_BIT_SET = 0x003A;
    public static final short OP_BIT_GET = 0x003B;
    public static final short OP_BIT_COUNT = 0x003C;
    public static final short OP_BIT_POS = 0x003D;
    public static final short OP_BIT_MASK = 0x003E;
    public static final short OP_BIT_OP = 0x003F;
    public static final short OP_Q_ENQUEUE = 0x0040;
    public static final short OP_Q_LEASE_JOB = 0x0041;
    public static final short OP_Q_ACK = 0x0042;
    public static final short OP_Q_NACK = 0x0043;

    public static final byte PRIORITY_HIGH = 0;
    public static final byte PRIORITY_NORMAL = 1;
    public static final byte PRIORITY_LOW = 2;

    public static final byte BITOP_AND = 0;
    public static final byte BITOP_OR = 1;
    public static final byte BITOP_XOR = 2;
    public static final byte BITOP_NOT = 3;
    public static final byte BITOP_ANDNOT = 4;

    public static final class MetatronException extends IOException {
        private static final long serialVersionUID = 1L;
        private final int code;

        public MetatronException(int code, String message) {
            super("metatron(" + code + "): " + message);
            this.code = code;
        }

        public int code() {
            return code;
        }
    }

    public record AuthResult(int nsId, int perms) {}
    public record RateLimitResult(boolean allowed, int remaining, long retryAfterMs) {}
    public record LeaseResult(boolean acquired, long fencingToken) {}
    public record EnqueueResult(long jobId, boolean dedupCacheHit, byte[] cachedResult) {}
    public record LeasedJob(long jobId, long fencingToken, int attempts, byte[] dedupKey, byte[] payload) {}
    public record AckResult(boolean ok, boolean cacheSkippedPressure) {}
    public record BitMaskResult(byte[] previous, byte[] current, long popcount) {}
    public record BitOpResult(long byteLen, long popcount) {}

    private record Frame(short opcode, int flags, int reqId, int nsId, int chunkSeq, byte[] payload) {}

    private final Socket socket;
    private final DataInputStream in;
    private final OutputStream out;
    private int nsId;
    private int perms;
    private int nextReqId = 1;
    private boolean analyze;
    private boolean perf;
    private boolean crc32cEnabled = true;
    private byte[] lastAnalyze;

    private MetatronClient(Socket socket) throws IOException {
        this.socket = socket;
        this.socket.setTcpNoDelay(true);
        this.in = new DataInputStream(socket.getInputStream());
        this.out = socket.getOutputStream();
    }

    public static MetatronClient connect(String host, int port, int timeoutMs) throws IOException {
        Socket sock = new Socket();
        sock.connect(new InetSocketAddress(host, port), timeoutMs);
        return new MetatronClient(sock);
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }

    public void setAnalyze(boolean enabled) {
        this.analyze = enabled;
    }

    public void setPerf(boolean enabled) {
        this.perf = enabled;
    }

    public Optional<byte[]> lastAnalyze() {
        return Optional.ofNullable(lastAnalyze);
    }

    public int nsId() {
        return nsId;
    }

    public int perms() {
        return perms;
    }

    public AuthResult auth(int targetNsId, String username, String password) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeStr(username);
        w.writeStr(password);
        Frame resp = request(OP_AUTH, w.finish(), targetNsId, crc32cEnabled ? FLAG_CRC32C : 0);
        BinReader r = new BinReader(resp.payload());
        int respNs = r.readI32();
        int respPerms = r.readI32();
        r.finish();
        if (targetNsId != 0 && respNs != targetNsId) {
            throw new MetatronException(400, "auth namespace mismatch: requested " + targetNsId + ", got " + respNs);
        }
        this.nsId = respNs;
        this.perms = respPerms;
        return new AuthResult(respNs, respPerms);
    }

    public void ping() throws IOException {
        lastAnalyze = null;
        Frame resp = request(OP_PING, new byte[0], nsId, defaultFlags());
        if (resp.opcode() != OP_PONG && resp.opcode() != OP_OK) {
            throw new MetatronException(400, "unexpected ping response opcode: " + resp.opcode());
        }
        if ((resp.flags() & (FLAG_ANALYZE | FLAG_PERF)) != 0 && resp.payload().length > 0) {
            lastAnalyze = resp.payload();
        }
    }

    public boolean set(byte[] key, byte[] value, long ttlMs, boolean pinned) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeBytes(value);
        w.writeI64(ttlMs);
        w.writeBool(pinned);
        Frame resp = request(OP_SET, w.finish(), nsId, defaultFlags());
        return decodeBoolOrOk(resp.payload());
    }

    public Optional<byte[]> get(byte[] key) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        Frame resp = request(OP_GET, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        byte[] val = r.readOptBytes();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return Optional.ofNullable(val);
    }

    public boolean del(byte[] key) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        Frame resp = request(OP_DEL, w.finish(), nsId, defaultFlags());
        return decodeBoolOrOk(resp.payload());
    }

    public boolean cas(byte[] key, byte[] expected, byte[] newValue, long ttlMs) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeOptBytes(expected);
        w.writeBytes(newValue);
        w.writeI64(ttlMs);
        Frame resp = request(OP_CAS, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        boolean swapped = r.readBool();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return swapped;
    }

    public long incr(byte[] key, long delta, long ttlMs) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeI64(delta);
        w.writeI64(ttlMs);
        Frame resp = request(OP_INCR, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        long value = r.readI64();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return value;
    }

    public RateLimitResult rateLimit(byte[] key, int limit, long windowMs, int cost) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeI32(limit);
        w.writeI64(windowMs);
        w.writeI32(cost);
        Frame resp = request(OP_RATE_LIMIT, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        boolean allowed = r.readBool();
        int remaining = r.readI32();
        long retryAfter = r.readI64();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return new RateLimitResult(allowed, remaining, retryAfter);
    }

    public LeaseResult leaseAcquire(byte[] key, byte[] owner, long ttlMs) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeBytes(owner);
        w.writeI64(ttlMs);
        Frame resp = request(OP_LEASE_ACQUIRE, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        boolean acquired = r.readBool();
        long token = r.readI64();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return new LeaseResult(acquired, token);
    }

    public LeaseResult leaseRenew(byte[] key, byte[] owner, long fencingToken, long ttlMs) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeBytes(owner);
        w.writeI64(fencingToken);
        w.writeI64(ttlMs);
        Frame resp = request(OP_LEASE_RENEW, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        boolean acquired = r.readBool();
        long token = r.readI64();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return new LeaseResult(acquired, token);
    }

    public boolean leaseRelease(byte[] key, byte[] owner, long fencingToken) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeBytes(owner);
        w.writeI64(fencingToken);
        Frame resp = request(OP_LEASE_RELEASE, w.finish(), nsId, defaultFlags());
        return decodeBoolOrOk(resp.payload());
    }

    public EnqueueResult qEnqueue(
        String queue,
        byte[] payload,
        byte[] dedupKey,
        byte priority,
        long delayMs,
        int maxRetries
    ) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeStr(queue);
        w.writeOptBytes(dedupKey);
        w.writeU8(priority);
        w.writeI64(delayMs);
        w.writeU16(maxRetries);
        w.writeBytes(payload);
        Frame resp = request(OP_Q_ENQUEUE, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        long jobId = r.readI64();
        boolean hit = r.readBool();
        byte[] cached = r.readOptBytes();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return new EnqueueResult(jobId, hit, cached);
    }

    public Optional<LeasedJob> qLeaseJob(String queue, long visibilityMs) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeStr(queue);
        w.writeI64(visibilityMs);
        Frame resp = request(OP_Q_LEASE_JOB, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        Long jobId = r.readOptI64();
        long token = r.readI64();
        int attempts = r.readU16();
        byte[] dedup = r.readOptBytes();
        byte[] payload = r.readBytes();
        lastAnalyze = r.readOptBytes();
        r.finish();
        if (jobId == null) {
            return Optional.empty();
        }
        return Optional.of(new LeasedJob(jobId, token, attempts, dedup, payload));
    }

    public AckResult qAck(String queue, long jobId, long fencingToken, byte[] result, long resultTtlMs) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeStr(queue);
        w.writeI64(jobId);
        w.writeI64(fencingToken);
        w.writeOptBytes(result);
        w.writeI64(resultTtlMs);
        Frame resp = request(OP_Q_ACK, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        boolean ok = r.readBool();
        boolean skipped = r.readBool();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return new AckResult(ok, skipped);
    }

    public boolean qNack(String queue, long jobId, long fencingToken, long requeueDelayMs) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeStr(queue);
        w.writeI64(jobId);
        w.writeI64(fencingToken);
        w.writeI64(requeueDelayMs);
        Frame resp = request(OP_Q_NACK, w.finish(), nsId, defaultFlags());
        return decodeBoolOrOk(resp.payload());
    }

    public boolean bitSet(byte[] key, long bitOffset, boolean value, long ttlMs, boolean pinned) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeI64(bitOffset);
        w.writeBool(value);
        w.writeI64(ttlMs);
        w.writeBool(pinned);
        Frame resp = request(OP_BIT_SET, w.finish(), nsId, defaultFlags());
        return decodeBoolOrOk(resp.payload());
    }

    public boolean bitGet(byte[] key, long bitOffset) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeI64(bitOffset);
        Frame resp = request(OP_BIT_GET, w.finish(), nsId, defaultFlags());
        return decodeBoolOrOk(resp.payload());
    }

    public long bitCount(byte[] key, long startByte, long endByte) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeI64(startByte);
        w.writeI64(endByte);
        Frame resp = request(OP_BIT_COUNT, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        long count = r.readI64();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return count;
    }

    public long bitPos(byte[] key, boolean bit, long startByte, long endByte) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeBool(bit);
        w.writeI64(startByte);
        w.writeI64(endByte);
        Frame resp = request(OP_BIT_POS, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        long pos = r.readI64();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return pos;
    }

    public BitMaskResult bitMask(byte[] key, int byteOffset, byte op, byte[] mask, long ttlMs, boolean pinned) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeBytes(key);
        w.writeI32(byteOffset);
        w.writeU8(op);
        w.writeBytes(mask);
        w.writeI64(ttlMs);
        w.writeBool(pinned);
        Frame resp = request(OP_BIT_MASK, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        byte[] prev = r.readBytes();
        byte[] cur = r.readBytes();
        long popcount = r.readI64();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return new BitMaskResult(prev, cur, popcount);
    }

    public BitOpResult bitOp(byte op, byte[] dstKey, List<byte[]> srcKeys, long ttlMs, boolean pinned) throws IOException {
        lastAnalyze = null;
        BinWriter w = new BinWriter();
        w.writeU8(op);
        w.writeBytes(dstKey);
        w.writeI32(srcKeys.size());
        for (byte[] k : srcKeys) {
            w.writeBytes(k);
        }
        w.writeI64(ttlMs);
        w.writeBool(pinned);
        Frame resp = request(OP_BIT_OP, w.finish(), nsId, defaultFlags());
        BinReader r = new BinReader(resp.payload());
        long byteLen = r.readI64();
        long popcount = r.readI64();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return new BitOpResult(byteLen, popcount);
    }

    private int defaultFlags() {
        int f = 0;
        if (crc32cEnabled) f |= FLAG_CRC32C;
        if (analyze) f |= FLAG_ANALYZE;
        if (perf) f |= FLAG_PERF;
        return f;
    }

    private int allocReqId() {
        int id = nextReqId++;
        if (nextReqId == 0) nextReqId = 1;
        return id;
    }

    private boolean decodeBoolOrOk(byte[] payload) throws IOException {
        if (payload.length == 0) return true;
        BinReader r = new BinReader(payload);
        boolean ok = r.readBool();
        lastAnalyze = r.readOptBytes();
        r.finish();
        return ok;
    }

    private Frame request(short op, byte[] payload, int reqNs, int flags) throws IOException {
        int reqId = allocReqId();
        if (payload.length <= MTR1_MAX_FRAME_LEN) {
            writeFrame(op, flags, reqId, reqNs, payload, 0, payload.length, 0);
        } else {
            int total = (payload.length + MTR1_MAX_FRAME_LEN - 1) / MTR1_MAX_FRAME_LEN;
            for (int seq = 0; seq < total; seq++) {
                int off = seq * MTR1_MAX_FRAME_LEN;
                int len = Math.min(MTR1_MAX_FRAME_LEN, payload.length - off);
                int cflag = (seq + 1 == total) ? FLAG_CHUNK_END : FLAG_CHUNK_MORE;
                writeFrame(op, flags | cflag, reqId, reqNs, payload, off, len, seq);
            }
        }
        out.flush();

        int expectedSeq = 0;
        boolean active = false;
        Frame first = null;
        List<byte[]> chunks = new ArrayList<>();
        while (true) {
            Frame f = readFrame();
            if (f.reqId() != reqId) {
                throw new MetatronException(400, "req_id mismatch: expected " + reqId + ", got " + f.reqId());
            }
            int cflag = f.flags() & CHUNK_FLAGS_MASK;
            if (cflag == 0) {
                if (active || f.chunkSeq() != 0) {
                    throw new MetatronException(400, "invalid unchunked frame");
                }
                return checkResponse(f);
            }
            if (f.chunkSeq() != expectedSeq) {
                throw new MetatronException(400, "chunk_seq mismatch: expected " + expectedSeq + ", got " + f.chunkSeq());
            }
            if (cflag == FLAG_CHUNK_MORE) {
                if (first == null) first = f;
                chunks.add(f.payload());
                expectedSeq++;
                active = true;
            } else if (cflag == FLAG_CHUNK_END) {
                chunks.add(f.payload());
                ByteArrayOutputStream assembled = new ByteArrayOutputStream();
                for (byte[] c : chunks) {
                    assembled.write(c);
                }
                Frame hdr = first != null ? first : f;
                return checkResponse(new Frame(
                    hdr.opcode(),
                    hdr.flags() & ~CHUNK_FLAGS_MASK,
                    hdr.reqId(),
                    hdr.nsId(),
                    0,
                    assembled.toByteArray()
                ));
            } else if (cflag == FLAG_CHUNK_ABORT) {
                throw new MetatronException(400, "peer aborted chunked MTR1 stream");
            }
        }
    }

    private Frame checkResponse(Frame f) throws IOException {
        if (f.opcode() == OP_ERR) {
            BinReader r = new BinReader(f.payload());
            int code = r.readU16();
            String msg = r.readStr();
            r.finish();
            throw new MetatronException(code, msg);
        }
        return f;
    }

    private void writeFrame(
        short op,
        int flags,
        int reqId,
        int reqNs,
        byte[] payload,
        int off,
        int len,
        int chunkSeq
    ) throws IOException {
        if (len > MTR1_MAX_FRAME_LEN) {
            throw new MetatronException(400, "frame payload exceeds max " + MTR1_MAX_FRAME_LEN);
        }
        int crc = 0;
        if ((flags & FLAG_CRC32C) != 0) {
            CRC32C c = new CRC32C();
            c.update(payload, off, len);
            crc = (int) c.getValue();
        }
        ByteBuffer hdr = ByteBuffer.allocate(MTR1_HEADER_LEN).order(ByteOrder.LITTLE_ENDIAN);
        hdr.put((byte) 'M').put((byte) 'T').put((byte) 'R').put((byte) '1');
        hdr.putShort((short) MTR1_VERSION);
        hdr.putShort(op);
        hdr.putInt(flags);
        hdr.putInt(reqId);
        hdr.putInt(reqNs);
        hdr.putInt(len);
        hdr.putInt(crc);
        hdr.putInt(chunkSeq);
        out.write(hdr.array());
        if (len > 0) {
            out.write(payload, off, len);
        }
    }

    private Frame readFrame() throws IOException {
        byte[] hdrRaw = new byte[MTR1_HEADER_LEN];
        in.readFully(hdrRaw);
        ByteBuffer hdr = ByteBuffer.wrap(hdrRaw).order(ByteOrder.LITTLE_ENDIAN);
        if (hdr.get() != 'M' || hdr.get() != 'T' || hdr.get() != 'R' || hdr.get() != '1') {
            throw new MetatronException(400, "invalid MTR1 frame magic");
        }
        int version = Short.toUnsignedInt(hdr.getShort());
        if (version != MTR1_VERSION) {
            throw new MetatronException(400, "unsupported MTR1 version: " + version);
        }
        short opcode = hdr.getShort();
        int flags = hdr.getInt();
        int chunkBits = flags & CHUNK_FLAGS_MASK;
        if (chunkBits != 0 && chunkBits != FLAG_CHUNK_MORE && chunkBits != FLAG_CHUNK_END && chunkBits != FLAG_CHUNK_ABORT) {
            throw new MetatronException(400, "mutually exclusive chunk flags set");
        }
        if ((flags & FLAG_ZSTD) != 0) {
            throw new MetatronException(400, "FLAG_ZSTD is not supported in java sdk");
        }
        int reqId = hdr.getInt();
        int respNs = hdr.getInt();
        int payloadLen = hdr.getInt();
        if (payloadLen < 0 || payloadLen > MTR1_MAX_FRAME_LEN) {
            throw new MetatronException(400, "frame payload_len exceeds max " + MTR1_MAX_FRAME_LEN);
        }
        int expectedCrc = hdr.getInt();
        int chunkSeq = hdr.getInt();
        byte[] payload = new byte[payloadLen];
        if (payloadLen > 0) {
            in.readFully(payload);
        }
        if ((flags & FLAG_CRC32C) != 0) {
            CRC32C c = new CRC32C();
            c.update(payload);
            int actual = (int) c.getValue();
            if (actual != expectedCrc) {
                throw new MetatronException(500, "frame crc32c mismatch");
            }
        }
        return new Frame(opcode, flags, reqId, respNs, chunkSeq, payload);
    }

    private static final class BinWriter {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private final ByteBuffer scratch = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);

        void writeU8(int v) {
            out.write(v & 0xFF);
        }

        void writeBool(boolean v) {
            writeU8(v ? 1 : 0);
        }

        void writeU16(int v) {
            scratch.clear();
            scratch.putShort((short) v);
            out.write(scratch.array(), 0, 2);
        }

        void writeI32(int v) {
            scratch.clear();
            scratch.putInt(v);
            out.write(scratch.array(), 0, 4);
        }

        void writeI64(long v) {
            scratch.clear();
            scratch.putLong(v);
            out.write(scratch.array(), 0, 8);
        }

        void writeBytes(byte[] b) {
            writeI32(b.length);
            out.write(b, 0, b.length);
        }

        void writeStr(String s) {
            writeBytes(s.getBytes(StandardCharsets.UTF_8));
        }

        void writeOptBytes(byte[] b) {
            if (b == null) {
                writeU8(0);
            } else {
                writeU8(1);
                writeBytes(b);
            }
        }

        byte[] finish() throws MetatronException {
            byte[] res = out.toByteArray();
            if (res.length > MTR1_MAX_FRAME_LEN) {
                throw new MetatronException(400, "encoded payload exceeds max " + MTR1_MAX_FRAME_LEN);
            }
            return res;
        }
    }

    private static final class BinReader {
        private final ByteBuffer buf;

        BinReader(byte[] src) throws MetatronException {
            if (src.length > MTR1_MAX_FRAME_LEN) {
                throw new MetatronException(400, "payload exceeds max " + MTR1_MAX_FRAME_LEN);
            }
            this.buf = ByteBuffer.wrap(src).order(ByteOrder.LITTLE_ENDIAN);
        }

        private void need(int n) throws MetatronException {
            if (n < 0 || n > buf.remaining()) {
                throw new MetatronException(400, "truncated payload");
            }
        }

        int readU8() throws MetatronException {
            need(1);
            return Byte.toUnsignedInt(buf.get());
        }

        boolean readBool() throws MetatronException {
            int b = readU8();
            if (b == 0) return false;
            if (b == 1) return true;
            throw new MetatronException(400, "invalid bool byte: " + b);
        }

        int readU16() throws MetatronException {
            need(2);
            return Short.toUnsignedInt(buf.getShort());
        }

        int readI32() throws MetatronException {
            need(4);
            return buf.getInt();
        }

        long readI64() throws MetatronException {
            need(8);
            return buf.getLong();
        }

        byte[] readBytes() throws MetatronException {
            int len = readI32();
            need(len);
            byte[] dst = new byte[len];
            buf.get(dst);
            return dst;
        }

        String readStr() throws MetatronException {
            return new String(readBytes(), StandardCharsets.UTF_8);
        }

        byte[] readOptBytes() throws MetatronException {
            int tag = readU8();
            if (tag == 0) return null;
            if (tag == 1) return readBytes();
            throw new MetatronException(400, "invalid option tag: " + tag);
        }

        Long readOptI64() throws MetatronException {
            int tag = readU8();
            if (tag == 0) return null;
            if (tag == 1) return readI64();
            throw new MetatronException(400, "invalid option tag: " + tag);
        }

        void finish() throws MetatronException {
            if (buf.hasRemaining()) {
                throw new MetatronException(400, "unexpected trailing payload bytes: " + buf.remaining());
            }
        }
    }
}
