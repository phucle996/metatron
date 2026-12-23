use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};
use std::ptr;

use crate::client::MetatronClient;
use crate::cluster::{MetatronClusterClient, ReadPreference};
use crate::error::Error;
use crate::payload::{BitMaskReq, BitOpReq, QAckReq, QEnqueueReq};
use crate::wire::{BitOpKind, JobPriority};

pub const MTR_OK: i32 = 0;
pub const MTR_ERR_INVALID_ARG: i32 = -400;

thread_local! {
    static TLS_LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

pub struct MetatronHandle {
    client: MetatronClient,
    last_error: CString,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrBytes {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl MtrBytes {
    const fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn from_vec(mut vec: Vec<u8>) -> Self {
        if vec.is_empty() {
            return Self::empty();
        }
        let ptr = vec.as_mut_ptr();
        let len = vec.len();
        let cap = vec.capacity();
        std::mem::forget(vec);
        Self { ptr, len, cap }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MtrRateLimitResult {
    pub allowed: u8,
    pub remaining: u32,
    pub retry_after_ms: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MtrLeaseResult {
    pub acquired: u8,
    pub fencing_token: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrCasOpts {
    pub expected_ptr: *const u8,
    pub expected_len: usize,
    pub has_expected: u8,
    pub new_val_ptr: *const u8,
    pub new_val_len: usize,
    pub ttl_ms: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrLeaseOpts {
    pub owner_ptr: *const u8,
    pub owner_len: usize,
    pub fencing_token: u64,
    pub ttl_ms: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrEnqueueOpts {
    pub dedup_ptr: *const u8,
    pub dedup_len: usize,
    pub has_dedup: u8,
    pub priority: u8,
    pub delay_ms: u64,
    pub max_retries: u16,
    pub payload_ptr: *const u8,
    pub payload_len: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrEnqueueResult {
    pub job_id: u64,
    pub dedup_cache_hit: u8,
    pub has_cached_result: u8,
    pub cached_result: MtrBytes,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrLeaseJobResult {
    pub has_job: u8,
    pub job_id: u64,
    pub fencing_token: u64,
    pub attempts: u16,
    pub has_dedup: u8,
    pub dedup_key: MtrBytes,
    pub payload: MtrBytes,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrAckOpts {
    pub job_id: u64,
    pub fencing_token: u64,
    pub result_ptr: *const u8,
    pub result_len: usize,
    pub has_result: u8,
    pub result_ttl_ms: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MtrAckResult {
    pub ok: u8,
    pub cache_skipped_pressure: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MtrBitSetOpts {
    pub bit_offset: u64,
    pub value: u8,
    pub ttl_ms: u64,
    pub pinned: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrBitMaskOpts {
    pub byte_offset: u32,
    pub op: u8,
    pub mask_ptr: *const u8,
    pub mask_len: usize,
    pub ttl_ms: u64,
    pub pinned: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrBitMaskResult {
    pub previous: MtrBytes,
    pub current: MtrBytes,
    pub popcount: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MtrBitOpOpts {
    pub op: u8,
    pub src_ptrs: *const *const u8,
    pub src_lens: *const usize,
    pub src_count: usize,
    pub ttl_ms: u64,
    pub pinned: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MtrBitOpResult {
    pub byte_len: u64,
    pub popcount: u64,
}

fn sanitize_cstring(msg: &str) -> CString {
    let clean: String = msg.replace('\0', " ");
    CString::new(clean).unwrap_or_default()
}

fn set_tls_error(msg: &str) {
    TLS_LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = sanitize_cstring(msg);
    });
}

fn set_handle_error(handle: &mut MetatronHandle, err: &Error) -> i32 {
    let msg = err.to_string();
    handle.last_error = sanitize_cstring(&msg);
    set_tls_error(&msg);
    -(err.code() as i32)
}

fn clear_handle_error(handle: &mut MetatronHandle) {
    handle.last_error = CString::default();
}

unsafe fn handle_mut<'a>(h: *mut MetatronHandle) -> Result<&'a mut MetatronHandle, i32> {
    if h.is_null() {
        set_tls_error("null MetatronHandle");
        return Err(MTR_ERR_INVALID_ARG);
    }
    // SAFETY: Caller guarantees `h` is a valid non-null handle returned by `mtr_connect`.
    Ok(unsafe { &mut *h })
}

unsafe fn cstr_arg<'a>(ptr: *const c_char, label: &str) -> Result<&'a str, Error> {
    if ptr.is_null() {
        return Err(Error::InvalidArgument(format!("null {label}")));
    }
    // SAFETY: Caller guarantees `ptr` points to a NUL-terminated C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map_err(|e| Error::InvalidArgument(format!("invalid utf-8 {label}: {e}")))
}

unsafe fn bytes_arg<'a>(ptr: *const u8, len: usize, label: &str) -> Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Error::InvalidArgument(format!(
            "null {label} with non-zero len"
        )));
    }
    // SAFETY: Caller guarantees `ptr` is valid for reads of `len` bytes.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// # Safety
/// `addr` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_connect(addr: *const c_char) -> *mut MetatronHandle {
    // SAFETY: Validated inside `cstr_arg`.
    let addr_str = match unsafe { cstr_arg(addr, "addr") } {
        Ok(s) => s,
        Err(e) => {
            set_tls_error(&e.to_string());
            return ptr::null_mut();
        }
    };
    match MetatronClient::connect(addr_str) {
        Ok(client) => Box::into_raw(Box::new(MetatronHandle {
            client,
            last_error: CString::default(),
        })),
        Err(e) => {
            set_tls_error(&e.to_string());
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` must be a valid handle from `mtr_connect`; `user` and `pass` must be NUL-terminated C strings; non-null out pointers must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_auth(
    h: *mut MetatronHandle,
    ns_id: u32,
    user: *const c_char,
    pass: *const c_char,
    out_ns_id: *mut u32,
    out_perms: *mut u32,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);

    // SAFETY: Validated inside `cstr_arg`.
    let user_str = match unsafe { cstr_arg(user, "user") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Validated inside `cstr_arg`.
    let pass_str = match unsafe { cstr_arg(pass, "pass") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.auth(ns_id, user_str, pass_str) {
        Ok(resp) => {
            if !out_ns_id.is_null() {
                // SAFETY: Caller provided a writable pointer.
                unsafe { *out_ns_id = resp.ns_id };
            }
            if !out_perms.is_null() {
                // SAFETY: Caller provided a writable pointer.
                unsafe { *out_perms = resp.perms };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle from `mtr_connect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_ping(h: *mut MetatronHandle) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    match handle.client.ping() {
        Ok(()) => MTR_OK,
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key`/`val` must be readable for `key_len`/`val_len` bytes when lengths are non-zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_set(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    val: *const u8,
    val_len: usize,
    ttl_ms: u64,
    pinned: u8,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);

    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Validated inside `bytes_arg`.
    let v = match unsafe { bytes_arg(val, val_len, "val") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.set(k, v, ttl_ms, pinned != 0) {
        Ok(_) => MTR_OK,
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key` must be readable for `key_len` bytes; `out_found` and `out_val` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_get(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    out_found: *mut u8,
    out_val: *mut MtrBytes,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if out_found.is_null() || out_val.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null out parameter".into()));
    }

    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.get(k) {
        Ok(Some(v)) => {
            // SAFETY: Non-null output pointers verified above.
            unsafe {
                *out_found = 1;
                *out_val = MtrBytes::from_vec(v);
            }
            MTR_OK
        }
        Ok(None) => {
            // SAFETY: Non-null output pointers verified above.
            unsafe {
                *out_found = 0;
                *out_val = MtrBytes::empty();
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key` must be readable for `key_len` bytes; non-null `out_deleted` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_del(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    out_deleted: *mut u8,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);

    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.del(k) {
        Ok(deleted) => {
            if !out_deleted.is_null() {
                // SAFETY: Caller provided a writable pointer.
                unsafe { *out_deleted = u8::from(deleted) };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key`, `opts` and its inner buffers must be readable; `out_swapped` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_cas(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    opts: *const MtrCasOpts,
    out_swapped: *mut u8,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if opts.is_null() || out_swapped.is_null() {
        return set_handle_error(
            handle,
            &Error::InvalidArgument("null opts or out_swapped".into()),
        );
    }
    // SAFETY: Non-null `opts` checked above.
    let opts_ref = unsafe { &*opts };

    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    let expected = if opts_ref.has_expected != 0 {
        // SAFETY: Validated inside `bytes_arg`.
        match unsafe { bytes_arg(opts_ref.expected_ptr, opts_ref.expected_len, "expected") } {
            Ok(s) => Some(s),
            Err(e) => return set_handle_error(handle, &e),
        }
    } else {
        None
    };
    // SAFETY: Validated inside `bytes_arg`.
    let new_val = match unsafe { bytes_arg(opts_ref.new_val_ptr, opts_ref.new_val_len, "new_val") }
    {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.cas(k, expected, new_val, opts_ref.ttl_ms) {
        Ok(swapped) => {
            // SAFETY: Non-null `out_swapped` checked above.
            unsafe { *out_swapped = u8::from(swapped) };
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key` must be readable for `key_len` bytes; `out_val` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_incr(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    delta: i64,
    ttl_ms: u64,
    out_val: *mut i64,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if out_val.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null out_val".into()));
    }
    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.incr(k, delta, ttl_ms) {
        Ok(v) => {
            // SAFETY: Non-null `out_val` checked above.
            unsafe { *out_val = v };
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key` must be readable for `key_len` bytes; `out_res` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_rate_limit(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    limit: u32,
    window_ms: u64,
    cost: u32,
    out_res: *mut MtrRateLimitResult,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if out_res.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null out_res".into()));
    }
    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.rate_limit(k, limit, window_ms, cost) {
        Ok(resp) => {
            // SAFETY: Non-null `out_res` checked above.
            unsafe {
                *out_res = MtrRateLimitResult {
                    allowed: u8::from(resp.allowed),
                    remaining: resp.remaining,
                    retry_after_ms: resp.retry_after_ms,
                };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key`/`owner` must be readable for their lengths; `out_res` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_lease_acquire(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    owner: *const u8,
    owner_len: usize,
    ttl_ms: u64,
    out_res: *mut MtrLeaseResult,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if out_res.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null out_res".into()));
    }
    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Validated inside `bytes_arg`.
    let o = match unsafe { bytes_arg(owner, owner_len, "owner") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.lease_acquire(k, o, ttl_ms) {
        Ok(resp) => {
            // SAFETY: Non-null `out_res` checked above.
            unsafe {
                *out_res = MtrLeaseResult {
                    acquired: u8::from(resp.acquired),
                    fencing_token: resp.fencing_token,
                };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key`, `opts` and its owner buffer must be readable; `out_res` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_lease_renew(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    opts: *const MtrLeaseOpts,
    out_res: *mut MtrLeaseResult,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if opts.is_null() || out_res.is_null() {
        return set_handle_error(
            handle,
            &Error::InvalidArgument("null opts or out_res".into()),
        );
    }
    // SAFETY: Non-null `opts` checked above.
    let opts_ref = unsafe { &*opts };
    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Validated inside `bytes_arg`.
    let o = match unsafe { bytes_arg(opts_ref.owner_ptr, opts_ref.owner_len, "owner") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle
        .client
        .lease_renew(k, o, opts_ref.fencing_token, opts_ref.ttl_ms)
    {
        Ok(resp) => {
            // SAFETY: Non-null `out_res` checked above.
            unsafe {
                *out_res = MtrLeaseResult {
                    acquired: u8::from(resp.acquired),
                    fencing_token: resp.fencing_token,
                };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key`, `opts` and its owner buffer must be readable; non-null `out_released` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_lease_release(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    opts: *const MtrLeaseOpts,
    out_released: *mut u8,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if opts.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null opts".into()));
    }
    // SAFETY: Non-null `opts` checked above.
    let opts_ref = unsafe { &*opts };
    // SAFETY: Validated inside `bytes_arg`.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Validated inside `bytes_arg`.
    let o = match unsafe { bytes_arg(opts_ref.owner_ptr, opts_ref.owner_len, "owner") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.lease_release(k, o, opts_ref.fencing_token) {
        Ok(released) => {
            if !out_released.is_null() {
                // SAFETY: Caller provided a writable pointer.
                unsafe { *out_released = u8::from(released) };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `queue` must be a NUL-terminated C string; `opts` and its buffers must be readable; `out_res` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_q_enqueue(
    h: *mut MetatronHandle,
    queue: *const c_char,
    opts: *const MtrEnqueueOpts,
    out_res: *mut MtrEnqueueResult,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if opts.is_null() || out_res.is_null() {
        return set_handle_error(
            handle,
            &Error::InvalidArgument("null opts or out_res".into()),
        );
    }
    // SAFETY: Non-null `opts` checked above.
    let opts_ref = unsafe { &*opts };
    // SAFETY: Validated inside `cstr_arg`.
    let q_str = match unsafe { cstr_arg(queue, "queue") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    let priority = match JobPriority::from_u8(opts_ref.priority) {
        Ok(p) => p,
        Err(e) => return set_handle_error(handle, &e),
    };
    let dedup_key = if opts_ref.has_dedup != 0 {
        // SAFETY: Validated inside `bytes_arg`.
        match unsafe { bytes_arg(opts_ref.dedup_ptr, opts_ref.dedup_len, "dedup") } {
            Ok(s) => Some(s.to_vec()),
            Err(e) => return set_handle_error(handle, &e),
        }
    } else {
        None
    };
    // SAFETY: Validated inside `bytes_arg`.
    let payload = match unsafe { bytes_arg(opts_ref.payload_ptr, opts_ref.payload_len, "payload") }
    {
        Ok(s) => s.to_vec(),
        Err(e) => return set_handle_error(handle, &e),
    };

    let req = QEnqueueReq {
        queue: q_str.to_owned(),
        dedup_key,
        priority,
        delay_ms: opts_ref.delay_ms,
        max_retries: opts_ref.max_retries,
        payload,
    };
    match handle.client.q_enqueue(&req) {
        Ok(resp) => {
            let (has_cached_result, cached_result) = match resp.cached_result {
                Some(b) => (1, MtrBytes::from_vec(b)),
                None => (0, MtrBytes::empty()),
            };
            // SAFETY: Non-null `out_res` checked above.
            unsafe {
                *out_res = MtrEnqueueResult {
                    job_id: resp.job_id,
                    dedup_cache_hit: u8::from(resp.dedup_cache_hit),
                    has_cached_result,
                    cached_result,
                };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `queue` must be a NUL-terminated C string; `out_res` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_q_lease_job(
    h: *mut MetatronHandle,
    queue: *const c_char,
    visibility_ms: u64,
    out_res: *mut MtrLeaseJobResult,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if out_res.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null out_res".into()));
    }
    // SAFETY: Validated inside `cstr_arg`.
    let q_str = match unsafe { cstr_arg(queue, "queue") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle.client.q_lease_job(q_str, visibility_ms) {
        Ok(resp) => {
            let (has_job, job_id) = match resp.job_id {
                Some(id) => (1, id),
                None => (0, 0),
            };
            let (has_dedup, dedup_key) = match resp.dedup_key {
                Some(b) => (1, MtrBytes::from_vec(b)),
                None => (0, MtrBytes::empty()),
            };
            // SAFETY: Non-null `out_res` checked above.
            unsafe {
                *out_res = MtrLeaseJobResult {
                    has_job,
                    job_id,
                    fencing_token: resp.fencing_token,
                    attempts: resp.attempts,
                    has_dedup,
                    dedup_key,
                    payload: MtrBytes::from_vec(resp.payload),
                };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `queue` must be a NUL-terminated C string; `opts` and its buffers must be readable; `out_res` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_q_ack(
    h: *mut MetatronHandle,
    queue: *const c_char,
    opts: *const MtrAckOpts,
    out_res: *mut MtrAckResult,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if opts.is_null() || out_res.is_null() {
        return set_handle_error(
            handle,
            &Error::InvalidArgument("null opts or out_res".into()),
        );
    }
    // SAFETY: Non-null `opts` checked above.
    let opts_ref = unsafe { &*opts };
    // SAFETY: Validated inside `cstr_arg`.
    let q_str = match unsafe { cstr_arg(queue, "queue") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    let result = if opts_ref.has_result != 0 {
        // SAFETY: Validated inside `bytes_arg`.
        match unsafe { bytes_arg(opts_ref.result_ptr, opts_ref.result_len, "result") } {
            Ok(s) => Some(s.to_vec()),
            Err(e) => return set_handle_error(handle, &e),
        }
    } else {
        None
    };

    let req = QAckReq {
        queue: q_str.to_owned(),
        job_id: opts_ref.job_id,
        fencing_token: opts_ref.fencing_token,
        result,
        result_ttl_ms: opts_ref.result_ttl_ms,
    };
    match handle.client.q_ack(&req) {
        Ok(resp) => {
            // SAFETY: Non-null `out_res` checked above.
            unsafe {
                *out_res = MtrAckResult {
                    ok: u8::from(resp.ok),
                    cache_skipped_pressure: u8::from(resp.cache_skipped_pressure),
                };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `queue` must be a NUL-terminated C string; non-null `out_ok` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_q_nack(
    h: *mut MetatronHandle,
    queue: *const c_char,
    job_id: u64,
    fencing_token: u64,
    requeue_delay_ms: u64,
    out_ok: *mut u8,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    // SAFETY: Validated inside `cstr_arg`.
    let q_str = match unsafe { cstr_arg(queue, "queue") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };

    match handle
        .client
        .q_nack(q_str, job_id, fencing_token, requeue_delay_ms)
    {
        Ok(ok) => {
            if !out_ok.is_null() {
                // SAFETY: Caller provided a writable pointer.
                unsafe { *out_ok = u8::from(ok) };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key` (`key_len` bytes) and `opts` must be readable; non-null `out_prev` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_bit_set(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    opts: *const MtrBitSetOpts,
    out_prev: *mut u8,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if opts.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null opts".into()));
    }
    // SAFETY: Validated inside `bytes_arg`.
    let key_slice = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Non-null `opts` checked above.
    let opts_ref = unsafe { &*opts };
    match handle.client.bit_set(
        key_slice,
        opts_ref.bit_offset,
        opts_ref.value != 0,
        opts_ref.ttl_ms,
        opts_ref.pinned != 0,
    ) {
        Ok(prev) => {
            if !out_prev.is_null() {
                // SAFETY: Caller provided a writable pointer.
                unsafe { *out_prev = u8::from(prev) };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key` (`key_len` bytes) must be readable; `out_val` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_bit_get(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    bit_offset: u64,
    out_val: *mut u8,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if out_val.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null out_val".into()));
    }
    // SAFETY: Validated inside `bytes_arg`.
    let key_slice = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    match handle.client.bit_get(key_slice, bit_offset) {
        Ok(val) => {
            // SAFETY: Non-null `out_val` checked above.
            unsafe { *out_val = u8::from(val) };
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key` (`key_len` bytes) must be readable; `out_count` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_bit_count(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    start_byte: i64,
    end_byte: i64,
    out_count: *mut u64,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if out_count.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null out_count".into()));
    }
    // SAFETY: Validated inside `bytes_arg`.
    let key_slice = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    match handle.client.bit_count(key_slice, start_byte, end_byte) {
        Ok(count) => {
            // SAFETY: Non-null `out_count` checked above.
            unsafe { *out_count = count };
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key` (`key_len` bytes) must be readable; `out_pos` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_bit_pos(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    bit: u8,
    start_byte: i64,
    end_byte: i64,
    out_pos: *mut i64,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if out_pos.is_null() {
        return set_handle_error(handle, &Error::InvalidArgument("null out_pos".into()));
    }
    // SAFETY: Validated inside `bytes_arg`.
    let key_slice = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    match handle
        .client
        .bit_pos(key_slice, bit != 0, start_byte, end_byte)
    {
        Ok(pos) => {
            // SAFETY: Non-null `out_pos` checked above.
            unsafe { *out_pos = pos.map_or(-1, |v| v as i64) };
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `key`, `opts`, and `opts.mask_ptr` must be readable; `out_res` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_bit_mask(
    h: *mut MetatronHandle,
    key: *const u8,
    key_len: usize,
    opts: *const MtrBitMaskOpts,
    out_res: *mut MtrBitMaskResult,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if opts.is_null() || out_res.is_null() {
        return set_handle_error(
            handle,
            &Error::InvalidArgument("null opts or out_res".into()),
        );
    }
    // SAFETY: Validated inside `bytes_arg`.
    let key_slice = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Non-null `opts` checked above.
    let opts_ref = unsafe { &*opts };
    let op = match BitOpKind::from_u8(opts_ref.op) {
        Ok(v) => v,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Validated inside `bytes_arg`.
    let mask_slice = match unsafe { bytes_arg(opts_ref.mask_ptr, opts_ref.mask_len, "mask") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    let req = BitMaskReq {
        key: key_slice.to_vec(),
        byte_offset: opts_ref.byte_offset,
        op,
        mask: mask_slice.to_vec(),
        ttl_ms: opts_ref.ttl_ms,
        pinned: opts_ref.pinned != 0,
    };
    match handle.client.bit_mask(&req) {
        Ok(resp) => {
            // SAFETY: Non-null `out_res` checked above.
            unsafe {
                *out_res = MtrBitMaskResult {
                    previous: MtrBytes::from_vec(resp.previous),
                    current: MtrBytes::from_vec(resp.current),
                    popcount: resp.popcount,
                };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle; `dst_key`, `opts`, and source arrays must be readable; `out_res` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_bit_op(
    h: *mut MetatronHandle,
    dst_key: *const u8,
    dst_key_len: usize,
    opts: *const MtrBitOpOpts,
    out_res: *mut MtrBitOpResult,
) -> i32 {
    // SAFETY: Validated inside `handle_mut`.
    let handle = match unsafe { handle_mut(h) } {
        Ok(v) => v,
        Err(code) => return code,
    };
    clear_handle_error(handle);
    if opts.is_null() || out_res.is_null() {
        return set_handle_error(
            handle,
            &Error::InvalidArgument("null opts or out_res".into()),
        );
    }
    // SAFETY: Validated inside `bytes_arg`.
    let dst_slice = match unsafe { bytes_arg(dst_key, dst_key_len, "dst_key") } {
        Ok(s) => s,
        Err(e) => return set_handle_error(handle, &e),
    };
    // SAFETY: Non-null `opts` checked above.
    let opts_ref = unsafe { &*opts };
    let op = match BitOpKind::from_u8(opts_ref.op) {
        Ok(v) => v,
        Err(e) => return set_handle_error(handle, &e),
    };
    if opts_ref.src_count == 0 || opts_ref.src_ptrs.is_null() || opts_ref.src_lens.is_null() {
        return set_handle_error(
            handle,
            &Error::InvalidArgument("bit_op requires non-empty source keys".into()),
        );
    }
    // SAFETY: Caller guarantees `src_ptrs` and `src_lens` have `src_count` readable elements.
    let ptrs = unsafe { std::slice::from_raw_parts(opts_ref.src_ptrs, opts_ref.src_count) };
    // SAFETY: Caller guarantees `src_lens` has `src_count` readable elements.
    let lens = unsafe { std::slice::from_raw_parts(opts_ref.src_lens, opts_ref.src_count) };
    let mut src_keys = Vec::with_capacity(opts_ref.src_count);
    for (&p, &l) in ptrs.iter().zip(lens.iter()) {
        // SAFETY: Validated inside `bytes_arg`.
        match unsafe { bytes_arg(p, l, "src_key") } {
            Ok(s) => src_keys.push(s.to_vec()),
            Err(e) => return set_handle_error(handle, &e),
        }
    }
    let req = BitOpReq {
        op,
        dst_key: dst_slice.to_vec(),
        src_keys,
        ttl_ms: opts_ref.ttl_ms,
        pinned: opts_ref.pinned != 0,
    };
    match handle.client.bit_op(&req) {
        Ok(resp) => {
            // SAFETY: Non-null `out_res` checked above.
            unsafe {
                *out_res = MtrBitOpResult {
                    byte_len: resp.byte_len,
                    popcount: resp.popcount,
                };
            }
            MTR_OK
        }
        Err(e) => set_handle_error(handle, &e),
    }
}

/// # Safety
/// `h` must be a valid handle from `mtr_connect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_set_analyze(h: *mut MetatronHandle, enabled: u8) {
    // SAFETY: Validated inside `handle_mut`.
    if let Ok(handle) = unsafe { handle_mut(h) } {
        handle.client.set_analyze(enabled != 0);
    }
}

/// # Safety
/// `h` must be a valid handle from `mtr_connect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_set_perf(h: *mut MetatronHandle, enabled: u8) {
    // SAFETY: Validated inside `handle_mut`.
    if let Ok(handle) = unsafe { handle_mut(h) } {
        handle.client.set_perf(enabled != 0);
    }
}

/// # Safety
/// `h` must be a valid handle; `out_has` and `out_bytes` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_last_analyze(
    h: *const MetatronHandle,
    out_has: *mut u8,
    out_bytes: *mut MtrBytes,
) -> i32 {
    if h.is_null() || out_has.is_null() || out_bytes.is_null() {
        set_tls_error("null argument to mtr_last_analyze");
        return MTR_ERR_INVALID_ARG;
    }
    // SAFETY: Caller guarantees `h` is a valid non-null handle.
    let handle = unsafe { &*h };
    match handle.client.last_analyze() {
        Some(raw) => {
            // SAFETY: Non-null output pointers verified above.
            unsafe {
                *out_has = 1;
                *out_bytes = MtrBytes::from_vec(raw.to_vec());
            }
        }
        None => {
            // SAFETY: Non-null output pointers verified above.
            unsafe {
                *out_has = 0;
                *out_bytes = MtrBytes::empty();
            }
        }
    }
    MTR_OK
}

/// # Safety
/// `bytes` must have been returned by this library and must not be freed more than once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_free_bytes(bytes: MtrBytes) {
    if bytes.ptr.is_null() || bytes.cap == 0 {
        return;
    }
    // SAFETY: `bytes` was produced by `MtrBytes::from_vec` from Rust's global allocator.
    drop(unsafe { Vec::from_raw_parts(bytes.ptr, bytes.len, bytes.cap) });
}

/// # Safety
/// `h` must be null or a valid handle from `mtr_connect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_last_error(h: *const MetatronHandle) -> *const c_char {
    if !h.is_null() {
        // SAFETY: Caller guarantees `h` is a valid non-null handle.
        let handle = unsafe { &*h };
        return handle.last_error.as_ptr();
    }
    TLS_LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// # Safety
/// `h` must be null or a valid handle from `mtr_connect` that has not already been closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_close(h: *mut MetatronHandle) {
    if h.is_null() {
        return;
    }
    // SAFETY: `h` was allocated by `Box::into_raw` in `mtr_connect` and is freed at most once.
    drop(unsafe { Box::from_raw(h) });
}

pub struct MetatronClusterHandle {
    client: MetatronClusterClient,
    last_error: CString,
}

unsafe fn cluster_handle_mut<'a>(
    h: *mut MetatronClusterHandle,
) -> std::result::Result<&'a mut MetatronClusterHandle, i32> {
    if h.is_null() {
        set_tls_error("null MetatronClusterHandle");
        return Err(MTR_ERR_INVALID_ARG);
    }
    // SAFETY: Caller guarantees `h` came from `mtr_cluster_connect` and is exclusively accessed.
    Ok(unsafe { &mut *h })
}

fn record_cluster_error(handle: &mut MetatronClusterHandle, err: &Error) -> i32 {
    let msg = err.to_string();
    let cstr = CString::new(msg.replace('\0', " ")).unwrap_or_default();
    handle.last_error = cstr;
    set_tls_error(&msg);
    -(i32::from(err.code()))
}

/// # Safety
/// `seeds_csv`, `user`, and `pass` must be valid NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_cluster_connect(
    seeds_csv: *const c_char,
    ns_id: u32,
    user: *const c_char,
    pass: *const c_char,
) -> *mut MetatronClusterHandle {
    // SAFETY: Caller guarantees valid NUL-terminated C strings.
    let (Ok(seeds_str), Ok(user_str), Ok(pass_str)) = (
        unsafe { cstr_arg(seeds_csv, "seeds_csv") },
        unsafe { cstr_arg(user, "user") },
        unsafe { cstr_arg(pass, "pass") },
    ) else {
        return ptr::null_mut();
    };
    let seeds: Vec<&str> = seeds_str
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    match MetatronClusterClient::connect(&seeds, ns_id, user_str, pass_str) {
        Ok(client) => Box::into_raw(Box::new(MetatronClusterHandle {
            client,
            last_error: CString::default(),
        })),
        Err(err) => {
            set_tls_error(&err.to_string());
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` must be a valid handle from `mtr_cluster_connect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_cluster_set_read_replica(h: *mut MetatronClusterHandle, enabled: u8) {
    // SAFETY: Validated inside `cluster_handle_mut`.
    if let Ok(handle) = unsafe { cluster_handle_mut(h) } {
        handle.client.set_read_preference(if enabled != 0 {
            ReadPreference::PreferReplica
        } else {
            ReadPreference::PrimaryOnly
        });
    }
}

/// # Safety
/// `h`, `key`, `out_found`, and `out_val` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_cluster_get(
    h: *mut MetatronClusterHandle,
    key: *const u8,
    key_len: usize,
    out_found: *mut u8,
    out_val: *mut MtrBytes,
) -> i32 {
    // SAFETY: Validated inside `cluster_handle_mut`.
    let handle = match unsafe { cluster_handle_mut(h) } {
        Ok(x) => x,
        Err(rc) => return rc,
    };
    if out_found.is_null() || out_val.is_null() {
        return record_cluster_error(
            handle,
            &Error::InvalidArgument("null output pointer".into()),
        );
    }
    // SAFETY: Caller guarantees `key..key+key_len` is readable.
    let key_slice = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(err) => return record_cluster_error(handle, &err),
    };
    match handle.client.get(key_slice) {
        Ok(Some(val)) => {
            // SAFETY: Non-null output pointers verified above.
            unsafe {
                *out_found = 1;
                *out_val = MtrBytes::from_vec(val);
            }
            MTR_OK
        }
        Ok(None) => {
            // SAFETY: Non-null output pointers verified above.
            unsafe {
                *out_found = 0;
                *out_val = MtrBytes::empty();
            }
            MTR_OK
        }
        Err(err) => record_cluster_error(handle, &err),
    }
}

/// # Safety
/// `h`, `key`, and `val` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_cluster_set(
    h: *mut MetatronClusterHandle,
    key: *const u8,
    key_len: usize,
    val: *const u8,
    val_len: usize,
    ttl_ms: u64,
    pinned: u8,
) -> i32 {
    // SAFETY: Validated inside `cluster_handle_mut`.
    let handle = match unsafe { cluster_handle_mut(h) } {
        Ok(x) => x,
        Err(rc) => return rc,
    };
    // SAFETY: Caller guarantees slices are readable.
    let k = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(err) => return record_cluster_error(handle, &err),
    };
    let v = match unsafe { bytes_arg(val, val_len, "val") } {
        Ok(s) => s,
        Err(err) => return record_cluster_error(handle, &err),
    };
    match handle.client.set(k, v, ttl_ms, pinned != 0) {
        Ok(_) => MTR_OK,
        Err(err) => record_cluster_error(handle, &err),
    }
}

/// # Safety
/// `h`, `key`, and `out_deleted` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_cluster_del(
    h: *mut MetatronClusterHandle,
    key: *const u8,
    key_len: usize,
    out_deleted: *mut u8,
) -> i32 {
    // SAFETY: Validated inside `cluster_handle_mut`.
    let handle = match unsafe { cluster_handle_mut(h) } {
        Ok(x) => x,
        Err(rc) => return rc,
    };
    if out_deleted.is_null() {
        return record_cluster_error(handle, &Error::InvalidArgument("null out_deleted".into()));
    }
    // SAFETY: Caller guarantees `key..key+key_len` is readable.
    let key_slice = match unsafe { bytes_arg(key, key_len, "key") } {
        Ok(s) => s,
        Err(err) => return record_cluster_error(handle, &err),
    };
    match handle.client.del(key_slice) {
        Ok(del) => {
            // SAFETY: Non-null verified above.
            unsafe {
                *out_deleted = u8::from(del);
            }
            MTR_OK
        }
        Err(err) => record_cluster_error(handle, &err),
    }
}

/// # Safety
/// `h` must be null or a valid handle from `mtr_cluster_connect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_cluster_last_error(h: *const MetatronClusterHandle) -> *const c_char {
    if !h.is_null() {
        // SAFETY: Caller guarantees `h` is a valid non-null handle.
        let handle = unsafe { &*h };
        return handle.last_error.as_ptr();
    }
    TLS_LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// # Safety
/// `h` must be null or a valid handle from `mtr_cluster_connect` not already closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtr_cluster_close(h: *mut MetatronClusterHandle) {
    if h.is_null() {
        return;
    }
    // SAFETY: `h` was allocated by `Box::into_raw` in `mtr_cluster_connect`.
    drop(unsafe { Box::from_raw(h) });
}
