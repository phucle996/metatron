const std = @import("std");

pub const MTR_OK: i32 = 0;
pub const MTR_ERR_INVALID_ARG: i32 = -400;
pub const MTR_ERR_AUTH_FAILED: i32 = -401;
pub const MTR_ERR_PERMISSION_DENIED: i32 = -403;
pub const MTR_ERR_NOT_FOUND: i32 = -404;
pub const MTR_ERR_CONFLICT: i32 = -409;
pub const MTR_ERR_QUOTA_EXCEEDED: i32 = -429;
pub const MTR_ERR_INTERNAL: i32 = -500;
pub const MTR_ERR_BUSY: i32 = -503;

pub const MTR_PRIORITY_HIGH: u8 = 0;
pub const MTR_PRIORITY_NORMAL: u8 = 1;
pub const MTR_PRIORITY_LOW: u8 = 2;

pub const MTR_BITOP_AND: u8 = 0;
pub const MTR_BITOP_OR: u8 = 1;
pub const MTR_BITOP_XOR: u8 = 2;
pub const MTR_BITOP_NOT: u8 = 3;
pub const MTR_BITOP_ANDNOT: u8 = 4;

pub const MetatronHandle = opaque {};

pub const MtrBytes = extern struct {
    ptr: ?[*]u8,
    len: usize,
    cap: usize,
};

pub const MtrRateLimitResult = extern struct {
    allowed: u8,
    remaining: u32,
    retry_after_ms: u64,
};

pub const MtrLeaseResult = extern struct {
    acquired: u8,
    fencing_token: u64,
};

pub const MtrCasOpts = extern struct {
    expected_ptr: ?[*]const u8,
    expected_len: usize,
    has_expected: u8,
    new_val_ptr: ?[*]const u8,
    new_val_len: usize,
    ttl_ms: u64,
};

pub const MtrLeaseOpts = extern struct {
    owner_ptr: ?[*]const u8,
    owner_len: usize,
    fencing_token: u64,
    ttl_ms: u64,
};

pub const MtrEnqueueOpts = extern struct {
    dedup_ptr: ?[*]const u8,
    dedup_len: usize,
    has_dedup: u8,
    priority: u8,
    delay_ms: u64,
    max_retries: u16,
    payload_ptr: ?[*]const u8,
    payload_len: usize,
};

pub const MtrEnqueueResult = extern struct {
    job_id: u64,
    dedup_cache_hit: u8,
    has_cached_result: u8,
    cached_result: MtrBytes,
};

pub const MtrLeaseJobResult = extern struct {
    has_job: u8,
    job_id: u64,
    fencing_token: u64,
    attempts: u16,
    has_dedup: u8,
    dedup_key: MtrBytes,
    payload: MtrBytes,
};

pub const MtrAckOpts = extern struct {
    job_id: u64,
    fencing_token: u64,
    result_ptr: ?[*]const u8,
    result_len: usize,
    has_result: u8,
    result_ttl_ms: u64,
};

pub const MtrAckResult = extern struct {
    ok: u8,
    cache_skipped_pressure: u8,
};

pub const MtrBitSetOpts = extern struct {
    bit_offset: u64,
    value: u8,
    ttl_ms: u64,
    pinned: u8,
};

pub const MtrBitMaskOpts = extern struct {
    byte_offset: u32,
    op: u8,
    mask_ptr: ?[*]const u8,
    mask_len: usize,
    ttl_ms: u64,
    pinned: u8,
};

pub const MtrBitMaskResult = extern struct {
    previous: MtrBytes,
    current: MtrBytes,
    popcount: u64,
};

pub const MtrBitOpOpts = extern struct {
    op: u8,
    src_ptrs: ?[*]const ?[*]const u8,
    src_lens: ?[*]const usize,
    src_count: usize,
    ttl_ms: u64,
    pinned: u8,
};

pub const MtrBitOpResult = extern struct {
    byte_len: u64,
    popcount: u64,
};

pub extern "c" fn mtr_connect(addr: [*:0]const u8) ?*MetatronHandle;
pub extern "c" fn mtr_auth(h: *MetatronHandle, ns_id: u32, user: [*:0]const u8, pass: [*:0]const u8, out_ns_id: ?*u32, out_perms: ?*u32) i32;
pub extern "c" fn mtr_ping(h: *MetatronHandle) i32;
pub extern "c" fn mtr_set(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, val: ?[*]const u8, val_len: usize, ttl_ms: u64, pinned: u8) i32;
pub extern "c" fn mtr_get(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, out_found: *u8, out_val: *MtrBytes) i32;
pub extern "c" fn mtr_del(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, out_deleted: ?*u8) i32;
pub extern "c" fn mtr_cas(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, opts: *const MtrCasOpts, out_swapped: *u8) i32;
pub extern "c" fn mtr_incr(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, delta: i64, ttl_ms: u64, out_val: *i64) i32;
pub extern "c" fn mtr_rate_limit(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, limit: u32, window_ms: u64, cost: u32, out_res: *MtrRateLimitResult) i32;
pub extern "c" fn mtr_lease_acquire(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, owner: ?[*]const u8, owner_len: usize, ttl_ms: u64, out_res: *MtrLeaseResult) i32;
pub extern "c" fn mtr_lease_renew(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, opts: *const MtrLeaseOpts, out_res: *MtrLeaseResult) i32;
pub extern "c" fn mtr_lease_release(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, opts: *const MtrLeaseOpts, out_released: ?*u8) i32;
pub extern "c" fn mtr_q_enqueue(h: *MetatronHandle, queue: [*:0]const u8, opts: *const MtrEnqueueOpts, out_res: *MtrEnqueueResult) i32;
pub extern "c" fn mtr_q_lease_job(h: *MetatronHandle, queue: [*:0]const u8, visibility_ms: u64, out_res: *MtrLeaseJobResult) i32;
pub extern "c" fn mtr_q_ack(h: *MetatronHandle, queue: [*:0]const u8, opts: *const MtrAckOpts, out_res: *MtrAckResult) i32;
pub extern "c" fn mtr_q_nack(h: *MetatronHandle, queue: [*:0]const u8, job_id: u64, fencing_token: u64, requeue_delay_ms: u64, out_ok: ?*u8) i32;
pub extern "c" fn mtr_bit_set(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, opts: *const MtrBitSetOpts, out_prev: ?*u8) i32;
pub extern "c" fn mtr_bit_get(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, bit_offset: u64, out_val: *u8) i32;
pub extern "c" fn mtr_bit_count(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, start_byte: i64, end_byte: i64, out_count: *u64) i32;
pub extern "c" fn mtr_bit_pos(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, bit: u8, start_byte: i64, end_byte: i64, out_pos: *i64) i32;
pub extern "c" fn mtr_bit_mask(h: *MetatronHandle, key: ?[*]const u8, key_len: usize, opts: *const MtrBitMaskOpts, out_res: *MtrBitMaskResult) i32;
pub extern "c" fn mtr_bit_op(h: *MetatronHandle, dst_key: ?[*]const u8, dst_key_len: usize, opts: *const MtrBitOpOpts, out_res: *MtrBitOpResult) i32;
pub extern "c" fn mtr_set_analyze(h: *MetatronHandle, enabled: u8) void;
pub extern "c" fn mtr_set_perf(h: *MetatronHandle, enabled: u8) void;
pub extern "c" fn mtr_last_analyze(h: *const MetatronHandle, out_has: *u8, out_bytes: *MtrBytes) i32;
pub extern "c" fn mtr_free_bytes(bytes: MtrBytes) void;
pub extern "c" fn mtr_last_error(h: ?*const MetatronHandle) ?[*:0]const u8;
pub extern "c" fn mtr_close(h: ?*MetatronHandle) void;

pub const Error = error{
    ConnectFailed,
    InvalidArgument,
    AuthFailed,
    PermissionDenied,
    NotFound,
    Conflict,
    QuotaExceeded,
    Busy,
    Internal,
};

pub const AuthResult = struct {
    ns_id: u32,
    perms: u32,
};

pub const RateLimitResult = struct {
    allowed: bool,
    remaining: u32,
    retry_after_ms: u64,
};

pub const LeaseResult = struct {
    acquired: bool,
    fencing_token: u64,
};

pub const AckResult = struct {
    ok: bool,
    cache_skipped_pressure: bool,
};

pub const Client = struct {
    handle: *MetatronHandle,

    pub fn connect(addr: [:0]const u8) Error!Client {
        const h = mtr_connect(addr.ptr) orelse return Error.ConnectFailed;
        return .{ .handle = h };
    }

    pub fn deinit(self: *Client) void {
        mtr_close(self.handle);
    }

    pub fn lastError(self: *const Client) []const u8 {
        const p = mtr_last_error(self.handle) orelse return "";
        return std.mem.span(p);
    }

    pub fn auth(self: *Client, ns_id: u32, user: [:0]const u8, pass: [:0]const u8) Error!AuthResult {
        var out_ns: u32 = 0;
        var out_perms: u32 = 0;
        try mapStatus(mtr_auth(self.handle, ns_id, user.ptr, pass.ptr, &out_ns, &out_perms));
        return .{ .ns_id = out_ns, .perms = out_perms };
    }

    pub fn ping(self: *Client) Error!void {
        try mapStatus(mtr_ping(self.handle));
    }

    pub fn set(self: *Client, key: []const u8, val: []const u8, ttl_ms: u64, pinned: bool) Error!void {
        try mapStatus(mtr_set(
            self.handle,
            key.ptr,
            key.len,
            val.ptr,
            val.len,
            ttl_ms,
            @intFromBool(pinned),
        ));
    }

    pub fn get(self: *Client, allocator: std.mem.Allocator, key: []const u8) (Error || std.mem.Allocator.Error)!?[]u8 {
        var found: u8 = 0;
        var raw = MtrBytes{ .ptr = null, .len = 0, .cap = 0 };
        try mapStatus(mtr_get(self.handle, key.ptr, key.len, &found, &raw));
        defer mtr_free_bytes(raw);
        if (found == 0) return null;
        if (raw.ptr == null or raw.len == 0) return try allocator.alloc(u8, 0);
        return try allocator.dupe(u8, raw.ptr.?[0..raw.len]);
    }

    pub fn del(self: *Client, key: []const u8) Error!bool {
        var deleted: u8 = 0;
        try mapStatus(mtr_del(self.handle, key.ptr, key.len, &deleted));
        return deleted != 0;
    }

    pub fn cas(self: *Client, key: []const u8, expected: ?[]const u8, new_val: []const u8, ttl_ms: u64) Error!bool {
        var opts = MtrCasOpts{
            .expected_ptr = if (expected) |e| e.ptr else null,
            .expected_len = if (expected) |e| e.len else 0,
            .has_expected = @intFromBool(expected != null),
            .new_val_ptr = new_val.ptr,
            .new_val_len = new_val.len,
            .ttl_ms = ttl_ms,
        };
        var swapped: u8 = 0;
        try mapStatus(mtr_cas(self.handle, key.ptr, key.len, &opts, &swapped));
        return swapped != 0;
    }

    pub fn incr(self: *Client, key: []const u8, delta: i64, ttl_ms: u64) Error!i64 {
        var out: i64 = 0;
        try mapStatus(mtr_incr(self.handle, key.ptr, key.len, delta, ttl_ms, &out));
        return out;
    }

    pub fn rateLimit(self: *Client, key: []const u8, limit: u32, window_ms: u64, cost: u32) Error!RateLimitResult {
        var raw = MtrRateLimitResult{ .allowed = 0, .remaining = 0, .retry_after_ms = 0 };
        try mapStatus(mtr_rate_limit(self.handle, key.ptr, key.len, limit, window_ms, cost, &raw));
        return .{
            .allowed = raw.allowed != 0,
            .remaining = raw.remaining,
            .retry_after_ms = raw.retry_after_ms,
        };
    }

    pub fn leaseAcquire(self: *Client, key: []const u8, owner: []const u8, ttl_ms: u64) Error!LeaseResult {
        var raw = MtrLeaseResult{ .acquired = 0, .fencing_token = 0 };
        try mapStatus(mtr_lease_acquire(self.handle, key.ptr, key.len, owner.ptr, owner.len, ttl_ms, &raw));
        return .{ .acquired = raw.acquired != 0, .fencing_token = raw.fencing_token };
    }

    pub fn leaseRenew(self: *Client, key: []const u8, owner: []const u8, fencing_token: u64, ttl_ms: u64) Error!LeaseResult {
        var opts = MtrLeaseOpts{
            .owner_ptr = owner.ptr,
            .owner_len = owner.len,
            .fencing_token = fencing_token,
            .ttl_ms = ttl_ms,
        };
        var raw = MtrLeaseResult{ .acquired = 0, .fencing_token = 0 };
        try mapStatus(mtr_lease_renew(self.handle, key.ptr, key.len, &opts, &raw));
        return .{ .acquired = raw.acquired != 0, .fencing_token = raw.fencing_token };
    }

    pub fn leaseRelease(self: *Client, key: []const u8, owner: []const u8, fencing_token: u64) Error!bool {
        var opts = MtrLeaseOpts{
            .owner_ptr = owner.ptr,
            .owner_len = owner.len,
            .fencing_token = fencing_token,
            .ttl_ms = 0,
        };
        var released: u8 = 0;
        try mapStatus(mtr_lease_release(self.handle, key.ptr, key.len, &opts, &released));
        return released != 0;
    }

    pub fn qAck(self: *Client, queue: [:0]const u8, job_id: u64, fencing_token: u64, result: ?[]const u8, result_ttl_ms: u64) Error!AckResult {
        var opts = MtrAckOpts{
            .job_id = job_id,
            .fencing_token = fencing_token,
            .result_ptr = if (result) |r| r.ptr else null,
            .result_len = if (result) |r| r.len else 0,
            .has_result = @intFromBool(result != null),
            .result_ttl_ms = result_ttl_ms,
        };
        var raw = MtrAckResult{ .ok = 0, .cache_skipped_pressure = 0 };
        try mapStatus(mtr_q_ack(self.handle, queue.ptr, &opts, &raw));
        return .{ .ok = raw.ok != 0, .cache_skipped_pressure = raw.cache_skipped_pressure != 0 };
    }

    pub fn qNack(self: *Client, queue: [:0]const u8, job_id: u64, fencing_token: u64, requeue_delay_ms: u64) Error!bool {
        var ok: u8 = 0;
        try mapStatus(mtr_q_nack(self.handle, queue.ptr, job_id, fencing_token, requeue_delay_ms, &ok));
        return ok != 0;
    }

    pub fn bitSet(self: *Client, key: []const u8, bit_offset: u64, value: bool, ttl_ms: u64, pinned: bool) Error!bool {
        var opts = MtrBitSetOpts{
            .bit_offset = bit_offset,
            .value = @intFromBool(value),
            .ttl_ms = ttl_ms,
            .pinned = @intFromBool(pinned),
        };
        var prev: u8 = 0;
        try mapStatus(mtr_bit_set(self.handle, key.ptr, key.len, &opts, &prev));
        return prev != 0;
    }

    pub fn bitGet(self: *Client, key: []const u8, bit_offset: u64) Error!bool {
        var val: u8 = 0;
        try mapStatus(mtr_bit_get(self.handle, key.ptr, key.len, bit_offset, &val));
        return val != 0;
    }

    pub fn bitCount(self: *Client, key: []const u8, start_byte: i64, end_byte: i64) Error!u64 {
        var count: u64 = 0;
        try mapStatus(mtr_bit_count(self.handle, key.ptr, key.len, start_byte, end_byte, &count));
        return count;
    }

    pub fn bitPos(self: *Client, key: []const u8, bit: bool, start_byte: i64, end_byte: i64) Error!?u64 {
        var pos: i64 = -1;
        try mapStatus(mtr_bit_pos(self.handle, key.ptr, key.len, @intFromBool(bit), start_byte, end_byte, &pos));
        if (pos < 0) return null;
        return @intCast(pos);
    }

    pub fn bitMask(
        self: *Client,
        allocator: std.mem.Allocator,
        key: []const u8,
        byte_offset: u32,
        op: u8,
        mask: []const u8,
        ttl_ms: u64,
        pinned: bool,
    ) (Error || std.mem.Allocator.Error)!struct { previous: []u8, current: []u8, popcount: u64 } {
        var opts = MtrBitMaskOpts{
            .byte_offset = byte_offset,
            .op = op,
            .mask_ptr = if (mask.len == 0) null else mask.ptr,
            .mask_len = mask.len,
            .ttl_ms = ttl_ms,
            .pinned = @intFromBool(pinned),
        };
        var raw = MtrBitMaskResult{
            .previous = .{ .ptr = null, .len = 0, .cap = 0 },
            .current = .{ .ptr = null, .len = 0, .cap = 0 },
            .popcount = 0,
        };
        try mapStatus(mtr_bit_mask(self.handle, key.ptr, key.len, &opts, &raw));
        defer mtr_free_bytes(raw.previous);
        defer mtr_free_bytes(raw.current);
        const prev = if (raw.previous.ptr != null and raw.previous.len > 0)
            try allocator.dupe(u8, raw.previous.ptr.?[0..raw.previous.len])
        else
            try allocator.alloc(u8, 0);
        errdefer allocator.free(prev);
        const cur = if (raw.current.ptr != null and raw.current.len > 0)
            try allocator.dupe(u8, raw.current.ptr.?[0..raw.current.len])
        else
            try allocator.alloc(u8, 0);
        return .{ .previous = prev, .current = cur, .popcount = raw.popcount };
    }

    pub fn bitOp(
        self: *Client,
        allocator: std.mem.Allocator,
        op: u8,
        dst_key: []const u8,
        src_keys: []const []const u8,
        ttl_ms: u64,
        pinned: bool,
    ) (Error || std.mem.Allocator.Error)!MtrBitOpResult {
        const ptrs = try allocator.alloc(?[*]const u8, src_keys.len);
        defer allocator.free(ptrs);
        const lens = try allocator.alloc(usize, src_keys.len);
        defer allocator.free(lens);
        for (src_keys, 0..) |k, idx| {
            ptrs[idx] = if (k.len == 0) null else k.ptr;
            lens[idx] = k.len;
        }
        var opts = MtrBitOpOpts{
            .op = op,
            .src_ptrs = if (ptrs.len == 0) null else ptrs.ptr,
            .src_lens = if (lens.len == 0) null else lens.ptr,
            .src_count = src_keys.len,
            .ttl_ms = ttl_ms,
            .pinned = @intFromBool(pinned),
        };
        var raw = MtrBitOpResult{ .byte_len = 0, .popcount = 0 };
        try mapStatus(mtr_bit_op(self.handle, dst_key.ptr, dst_key.len, &opts, &raw));
        return raw;
    }

    pub fn setAnalyze(self: *Client, enabled: bool) void {
        mtr_set_analyze(self.handle, @intFromBool(enabled));
    }

    pub fn setPerf(self: *Client, enabled: bool) void {
        mtr_set_perf(self.handle, @intFromBool(enabled));
    }
};

fn mapStatus(rc: i32) Error!void {
    return switch (rc) {
        MTR_OK => {},
        MTR_ERR_INVALID_ARG => Error.InvalidArgument,
        MTR_ERR_AUTH_FAILED => Error.AuthFailed,
        MTR_ERR_PERMISSION_DENIED => Error.PermissionDenied,
        MTR_ERR_NOT_FOUND => Error.NotFound,
        MTR_ERR_CONFLICT => Error.Conflict,
        MTR_ERR_QUOTA_EXCEEDED => Error.QuotaExceeded,
        MTR_ERR_BUSY => Error.Busy,
        else => Error.Internal,
    };
}

test "connect error" {
    const res = Client.connect("127.0.0.1:1");
    try std.testing.expectError(Error.ConnectFailed, res);
}
