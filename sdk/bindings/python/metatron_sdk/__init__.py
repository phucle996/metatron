from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

MTR_OK = 0
MTR_PRIORITY_HIGH = 0
MTR_PRIORITY_NORMAL = 1
MTR_PRIORITY_LOW = 2


class MetatronError(RuntimeError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"metatron({code}): {message}")
        self.code = code
        self.message = message


class _MtrBytes(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


class _MtrRateLimitResult(ctypes.Structure):
    _fields_ = [
        ("allowed", ctypes.c_uint8),
        ("remaining", ctypes.c_uint32),
        ("retry_after_ms", ctypes.c_uint64),
    ]


class _MtrLeaseResult(ctypes.Structure):
    _fields_ = [
        ("acquired", ctypes.c_uint8),
        ("fencing_token", ctypes.c_uint64),
    ]


class _MtrCasOpts(ctypes.Structure):
    _fields_ = [
        ("expected_ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("expected_len", ctypes.c_size_t),
        ("has_expected", ctypes.c_uint8),
        ("new_val_ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("new_val_len", ctypes.c_size_t),
        ("ttl_ms", ctypes.c_uint64),
    ]


class _MtrLeaseOpts(ctypes.Structure):
    _fields_ = [
        ("owner_ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("owner_len", ctypes.c_size_t),
        ("fencing_token", ctypes.c_uint64),
        ("ttl_ms", ctypes.c_uint64),
    ]


class _MtrEnqueueOpts(ctypes.Structure):
    _fields_ = [
        ("dedup_ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("dedup_len", ctypes.c_size_t),
        ("has_dedup", ctypes.c_uint8),
        ("priority", ctypes.c_uint8),
        ("delay_ms", ctypes.c_uint64),
        ("max_retries", ctypes.c_uint16),
        ("payload_ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("payload_len", ctypes.c_size_t),
    ]


class _MtrEnqueueResult(ctypes.Structure):
    _fields_ = [
        ("job_id", ctypes.c_uint64),
        ("dedup_cache_hit", ctypes.c_uint8),
        ("has_cached_result", ctypes.c_uint8),
        ("cached_result", _MtrBytes),
    ]


class _MtrLeaseJobResult(ctypes.Structure):
    _fields_ = [
        ("has_job", ctypes.c_uint8),
        ("job_id", ctypes.c_uint64),
        ("fencing_token", ctypes.c_uint64),
        ("attempts", ctypes.c_uint16),
        ("has_dedup", ctypes.c_uint8),
        ("dedup_key", _MtrBytes),
        ("payload", _MtrBytes),
    ]


class _MtrAckOpts(ctypes.Structure):
    _fields_ = [
        ("job_id", ctypes.c_uint64),
        ("fencing_token", ctypes.c_uint64),
        ("result_ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("result_len", ctypes.c_size_t),
        ("has_result", ctypes.c_uint8),
        ("result_ttl_ms", ctypes.c_uint64),
    ]


class _MtrAckResult(ctypes.Structure):
    _fields_ = [
        ("ok", ctypes.c_uint8),
        ("cache_skipped_pressure", ctypes.c_uint8),
    ]


MTR_BITOP_AND = 0
MTR_BITOP_OR = 1
MTR_BITOP_XOR = 2
MTR_BITOP_NOT = 3
MTR_BITOP_ANDNOT = 4


class _MtrBitSetOpts(ctypes.Structure):
    _fields_ = [
        ("bit_offset", ctypes.c_uint64),
        ("value", ctypes.c_uint8),
        ("ttl_ms", ctypes.c_uint64),
        ("pinned", ctypes.c_uint8),
    ]


class _MtrBitMaskOpts(ctypes.Structure):
    _fields_ = [
        ("byte_offset", ctypes.c_uint32),
        ("op", ctypes.c_uint8),
        ("mask_ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("mask_len", ctypes.c_size_t),
        ("ttl_ms", ctypes.c_uint64),
        ("pinned", ctypes.c_uint8),
    ]


class _MtrBitMaskResult(ctypes.Structure):
    _fields_ = [
        ("previous", _MtrBytes),
        ("current", _MtrBytes),
        ("popcount", ctypes.c_uint64),
    ]


class _MtrBitOpOpts(ctypes.Structure):
    _fields_ = [
        ("op", ctypes.c_uint8),
        ("src_ptrs", ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8))),
        ("src_lens", ctypes.POINTER(ctypes.c_size_t)),
        ("src_count", ctypes.c_size_t),
        ("ttl_ms", ctypes.c_uint64),
        ("pinned", ctypes.c_uint8),
    ]


class _MtrBitOpResult(ctypes.Structure):
    _fields_ = [
        ("byte_len", ctypes.c_uint64),
        ("popcount", ctypes.c_uint64),
    ]


@dataclass(frozen=True)
class AuthResult:
    ns_id: int
    perms: int


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after_ms: int


@dataclass(frozen=True)
class LeaseResult:
    acquired: bool
    fencing_token: int


@dataclass(frozen=True)
class EnqueueResult:
    job_id: int
    dedup_cache_hit: bool
    cached_result: Optional[bytes]


@dataclass(frozen=True)
class LeasedJob:
    job_id: int
    fencing_token: int
    attempts: int
    dedup_key: Optional[bytes]
    payload: bytes


@dataclass(frozen=True)
class AckResult:
    ok: bool
    cache_skipped_pressure: bool


@dataclass(frozen=True)
class BitMaskResult:
    previous: bytes
    current: bytes
    popcount: int


@dataclass(frozen=True)
class BitOpResult:
    byte_len: int
    popcount: int


_LIB_CACHE: Optional[ctypes.CDLL] = None


def _default_lib_path() -> str:
    env = os.environ.get("METATRON_CLIENT_LIB")
    if env:
        return env
    base = Path(__file__).resolve().parents[3] / "metatron-client" / "target" / "release"
    for name in ("libmetatron_client.so", "libmetatron_client.dylib", "metatron_client.dll"):
        candidate = base / name
        if candidate.exists():
            return str(candidate)
    return "libmetatron_client.so"


def _load_lib(lib_path: Optional[str] = None) -> ctypes.CDLL:
    global _LIB_CACHE
    if lib_path is None and _LIB_CACHE is not None:
        return _LIB_CACHE
    lib = ctypes.CDLL(lib_path or _default_lib_path())
    u8_ptr = ctypes.POINTER(ctypes.c_uint8)
    handle_p = ctypes.c_void_p

    lib.mtr_connect.argtypes = [ctypes.c_char_p]
    lib.mtr_connect.restype = handle_p

    lib.mtr_auth.argtypes = [
        handle_p,
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.mtr_auth.restype = ctypes.c_int32

    lib.mtr_ping.argtypes = [handle_p]
    lib.mtr_ping.restype = ctypes.c_int32

    lib.mtr_set.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.c_uint8,
    ]
    lib.mtr_set.restype = ctypes.c_int32

    lib.mtr_get.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(_MtrBytes),
    ]
    lib.mtr_get.restype = ctypes.c_int32

    lib.mtr_del.argtypes = [handle_p, u8_ptr, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint8)]
    lib.mtr_del.restype = ctypes.c_int32

    lib.mtr_cas.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.POINTER(_MtrCasOpts),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.mtr_cas.restype = ctypes.c_int32

    lib.mtr_incr.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_int64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_int64),
    ]
    lib.mtr_incr.restype = ctypes.c_int32

    lib.mtr_rate_limit.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.POINTER(_MtrRateLimitResult),
    ]
    lib.mtr_rate_limit.restype = ctypes.c_int32

    lib.mtr_lease_acquire.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.POINTER(_MtrLeaseResult),
    ]
    lib.mtr_lease_acquire.restype = ctypes.c_int32

    lib.mtr_lease_renew.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.POINTER(_MtrLeaseOpts),
        ctypes.POINTER(_MtrLeaseResult),
    ]
    lib.mtr_lease_renew.restype = ctypes.c_int32

    lib.mtr_lease_release.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.POINTER(_MtrLeaseOpts),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.mtr_lease_release.restype = ctypes.c_int32

    lib.mtr_q_enqueue.argtypes = [
        handle_p,
        ctypes.c_char_p,
        ctypes.POINTER(_MtrEnqueueOpts),
        ctypes.POINTER(_MtrEnqueueResult),
    ]
    lib.mtr_q_enqueue.restype = ctypes.c_int32

    lib.mtr_q_lease_job.argtypes = [
        handle_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.POINTER(_MtrLeaseJobResult),
    ]
    lib.mtr_q_lease_job.restype = ctypes.c_int32

    lib.mtr_q_ack.argtypes = [
        handle_p,
        ctypes.c_char_p,
        ctypes.POINTER(_MtrAckOpts),
        ctypes.POINTER(_MtrAckResult),
    ]
    lib.mtr_q_ack.restype = ctypes.c_int32

    lib.mtr_q_nack.argtypes = [
        handle_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.mtr_q_nack.restype = ctypes.c_int32

    lib.mtr_bit_set.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.POINTER(_MtrBitSetOpts),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.mtr_bit_set.restype = ctypes.c_int32

    lib.mtr_bit_get.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.mtr_bit_get.restype = ctypes.c_int32

    lib.mtr_bit_count.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.mtr_bit_count.restype = ctypes.c_int32

    lib.mtr_bit_pos.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.c_uint8,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.POINTER(ctypes.c_int64),
    ]
    lib.mtr_bit_pos.restype = ctypes.c_int32

    lib.mtr_bit_mask.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.POINTER(_MtrBitMaskOpts),
        ctypes.POINTER(_MtrBitMaskResult),
    ]
    lib.mtr_bit_mask.restype = ctypes.c_int32

    lib.mtr_bit_op.argtypes = [
        handle_p,
        u8_ptr,
        ctypes.c_size_t,
        ctypes.POINTER(_MtrBitOpOpts),
        ctypes.POINTER(_MtrBitOpResult),
    ]
    lib.mtr_bit_op.restype = ctypes.c_int32

    lib.mtr_set_analyze.argtypes = [handle_p, ctypes.c_uint8]
    lib.mtr_set_analyze.restype = None

    lib.mtr_set_perf.argtypes = [handle_p, ctypes.c_uint8]
    lib.mtr_set_perf.restype = None

    lib.mtr_last_analyze.argtypes = [
        handle_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(_MtrBytes),
    ]
    lib.mtr_last_analyze.restype = ctypes.c_int32

    lib.mtr_free_bytes.argtypes = [_MtrBytes]
    lib.mtr_free_bytes.restype = None

    lib.mtr_last_error.argtypes = [handle_p]
    lib.mtr_last_error.restype = ctypes.c_char_p

    lib.mtr_close.argtypes = [handle_p]
    lib.mtr_close.restype = None

    if lib_path is None:
        _LIB_CACHE = lib
    return lib


def _to_buf(data: bytes | bytearray | str) -> tuple[ctypes.Array[ctypes.c_uint8] | None, int]:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if not raw:
        return None, 0
    return (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw), len(raw)


def _extract_bytes(lib: ctypes.CDLL, raw: _MtrBytes) -> bytes:
    try:
        if not raw.ptr or raw.len == 0:
            return b""
        return ctypes.string_at(raw.ptr, raw.len)
    finally:
        lib.mtr_free_bytes(raw)


class MetatronClient:
    def __init__(self, handle: int, lib: ctypes.CDLL) -> None:
        self._handle: Optional[int] = handle
        self._lib = lib

    @classmethod
    def connect(cls, addr: str, lib_path: Optional[str] = None) -> MetatronClient:
        lib = _load_lib(lib_path)
        h = lib.mtr_connect(addr.encode("utf-8"))
        if not h:
            err = lib.mtr_last_error(None)
            raise MetatronError(-500, err.decode("utf-8", errors="replace") if err else "connect failed")
        return cls(h, lib)

    def close(self) -> None:
        if self._handle is not None:
            self._lib.mtr_close(self._handle)
            self._handle = None

    def __enter__(self) -> MetatronClient:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _check(self, rc: int) -> None:
        if rc != MTR_OK:
            err = self._lib.mtr_last_error(self._handle)
            msg = err.decode("utf-8", errors="replace") if err else "metatron error"
            raise MetatronError(rc, msg)

    def auth(self, ns_id: int, username: str, password: str) -> AuthResult:
        out_ns = ctypes.c_uint32(0)
        out_perms = ctypes.c_uint32(0)
        self._check(
            self._lib.mtr_auth(
                self._handle,
                ns_id,
                username.encode("utf-8"),
                password.encode("utf-8"),
                ctypes.byref(out_ns),
                ctypes.byref(out_perms),
            )
        )
        return AuthResult(ns_id=out_ns.value, perms=out_perms.value)

    def ping(self) -> None:
        self._check(self._lib.mtr_ping(self._handle))

    def set(self, key: bytes | str, value: bytes | str, ttl_ms: int = 0, pinned: bool = False) -> None:
        kb, kl = _to_buf(key)
        vb, vl = _to_buf(value)
        self._check(self._lib.mtr_set(self._handle, kb, kl, vb, vl, ttl_ms, 1 if pinned else 0))

    def get(self, key: bytes | str) -> Optional[bytes]:
        kb, kl = _to_buf(key)
        found = ctypes.c_uint8(0)
        raw = _MtrBytes()
        self._check(self._lib.mtr_get(self._handle, kb, kl, ctypes.byref(found), ctypes.byref(raw)))
        data = _extract_bytes(self._lib, raw)
        return data if found.value else None

    def delete(self, key: bytes | str) -> bool:
        kb, kl = _to_buf(key)
        deleted = ctypes.c_uint8(0)
        self._check(self._lib.mtr_del(self._handle, kb, kl, ctypes.byref(deleted)))
        return bool(deleted.value)

    def cas(
        self,
        key: bytes | str,
        expected: Optional[bytes | str],
        new_value: bytes | str,
        ttl_ms: int = 0,
    ) -> bool:
        kb, kl = _to_buf(key)
        nb, nl = _to_buf(new_value)
        eb, el = _to_buf(expected) if expected is not None else (None, 0)
        opts = _MtrCasOpts(
            expected_ptr=eb,
            expected_len=el,
            has_expected=1 if expected is not None else 0,
            new_val_ptr=nb,
            new_val_len=nl,
            ttl_ms=ttl_ms,
        )
        swapped = ctypes.c_uint8(0)
        self._check(self._lib.mtr_cas(self._handle, kb, kl, ctypes.byref(opts), ctypes.byref(swapped)))
        return bool(swapped.value)

    def incr(self, key: bytes | str, delta: int, ttl_ms: int = 0) -> int:
        kb, kl = _to_buf(key)
        out = ctypes.c_int64(0)
        self._check(self._lib.mtr_incr(self._handle, kb, kl, delta, ttl_ms, ctypes.byref(out)))
        return out.value

    def rate_limit(self, key: bytes | str, limit: int, window_ms: int, cost: int = 1) -> RateLimitResult:
        kb, kl = _to_buf(key)
        raw = _MtrRateLimitResult()
        self._check(self._lib.mtr_rate_limit(self._handle, kb, kl, limit, window_ms, cost, ctypes.byref(raw)))
        return RateLimitResult(
            allowed=bool(raw.allowed),
            remaining=raw.remaining,
            retry_after_ms=raw.retry_after_ms,
        )

    def lease_acquire(self, key: bytes | str, owner: bytes | str, ttl_ms: int) -> LeaseResult:
        kb, kl = _to_buf(key)
        ob, ol = _to_buf(owner)
        raw = _MtrLeaseResult()
        self._check(self._lib.mtr_lease_acquire(self._handle, kb, kl, ob, ol, ttl_ms, ctypes.byref(raw)))
        return LeaseResult(acquired=bool(raw.acquired), fencing_token=raw.fencing_token)

    def lease_renew(
        self,
        key: bytes | str,
        owner: bytes | str,
        fencing_token: int,
        ttl_ms: int,
    ) -> LeaseResult:
        kb, kl = _to_buf(key)
        ob, ol = _to_buf(owner)
        opts = _MtrLeaseOpts(owner_ptr=ob, owner_len=ol, fencing_token=fencing_token, ttl_ms=ttl_ms)
        raw = _MtrLeaseResult()
        self._check(self._lib.mtr_lease_renew(self._handle, kb, kl, ctypes.byref(opts), ctypes.byref(raw)))
        return LeaseResult(acquired=bool(raw.acquired), fencing_token=raw.fencing_token)

    def lease_release(self, key: bytes | str, owner: bytes | str, fencing_token: int) -> bool:
        kb, kl = _to_buf(key)
        ob, ol = _to_buf(owner)
        opts = _MtrLeaseOpts(owner_ptr=ob, owner_len=ol, fencing_token=fencing_token, ttl_ms=0)
        released = ctypes.c_uint8(0)
        self._check(
            self._lib.mtr_lease_release(self._handle, kb, kl, ctypes.byref(opts), ctypes.byref(released))
        )
        return bool(released.value)

    def q_enqueue(
        self,
        queue: str,
        payload: bytes | str,
        dedup_key: Optional[bytes | str] = None,
        priority: int = MTR_PRIORITY_NORMAL,
        delay_ms: int = 0,
        max_retries: int = 3,
    ) -> EnqueueResult:
        pb, pl = _to_buf(payload)
        db, dl = _to_buf(dedup_key) if dedup_key is not None else (None, 0)
        opts = _MtrEnqueueOpts(
            dedup_ptr=db,
            dedup_len=dl,
            has_dedup=1 if dedup_key is not None else 0,
            priority=priority,
            delay_ms=delay_ms,
            max_retries=max_retries,
            payload_ptr=pb,
            payload_len=pl,
        )
        raw = _MtrEnqueueResult()
        self._check(self._lib.mtr_q_enqueue(self._handle, queue.encode("utf-8"), ctypes.byref(opts), ctypes.byref(raw)))
        cached = _extract_bytes(self._lib, raw.cached_result)
        return EnqueueResult(
            job_id=raw.job_id,
            dedup_cache_hit=bool(raw.dedup_cache_hit),
            cached_result=cached if raw.has_cached_result else None,
        )

    def q_lease_job(self, queue: str, visibility_ms: int = 30_000) -> Optional[LeasedJob]:
        raw = _MtrLeaseJobResult()
        self._check(self._lib.mtr_q_lease_job(self._handle, queue.encode("utf-8"), visibility_ms, ctypes.byref(raw)))
        dedup = _extract_bytes(self._lib, raw.dedup_key)
        payload = _extract_bytes(self._lib, raw.payload)
        if not raw.has_job:
            return None
        return LeasedJob(
            job_id=raw.job_id,
            fencing_token=raw.fencing_token,
            attempts=raw.attempts,
            dedup_key=dedup if raw.has_dedup else None,
            payload=payload,
        )

    def q_ack(
        self,
        queue: str,
        job_id: int,
        fencing_token: int,
        result: Optional[bytes | str] = None,
        result_ttl_ms: int = 0,
    ) -> AckResult:
        rb, rl = _to_buf(result) if result is not None else (None, 0)
        opts = _MtrAckOpts(
            job_id=job_id,
            fencing_token=fencing_token,
            result_ptr=rb,
            result_len=rl,
            has_result=1 if result is not None else 0,
            result_ttl_ms=result_ttl_ms,
        )
        raw = _MtrAckResult()
        self._check(self._lib.mtr_q_ack(self._handle, queue.encode("utf-8"), ctypes.byref(opts), ctypes.byref(raw)))
        return AckResult(ok=bool(raw.ok), cache_skipped_pressure=bool(raw.cache_skipped_pressure))

    def q_nack(self, queue: str, job_id: int, fencing_token: int, requeue_delay_ms: int = 0) -> bool:
        ok = ctypes.c_uint8(0)
        self._check(
            self._lib.mtr_q_nack(
                self._handle,
                queue.encode("utf-8"),
                job_id,
                fencing_token,
                requeue_delay_ms,
                ctypes.byref(ok),
            )
        )
        return bool(ok.value)

    def set_analyze(self, enabled: bool) -> None:
        self._lib.mtr_set_analyze(self._handle, 1 if enabled else 0)

    def set_perf(self, enabled: bool) -> None:
        self._lib.mtr_set_perf(self._handle, 1 if enabled else 0)

    def last_analyze(self) -> Optional[bytes]:
        has = ctypes.c_uint8(0)
        raw = _MtrBytes()
        self._check(self._lib.mtr_last_analyze(self._handle, ctypes.byref(has), ctypes.byref(raw)))
        data = _extract_bytes(self._lib, raw)
        return data if has.value else None

    def bit_set(
        self,
        key: bytes | str,
        bit_offset: int,
        value: bool,
        ttl_ms: int = 0,
        pinned: bool = False,
    ) -> bool:
        kb, kl = _to_buf(key)
        opts = _MtrBitSetOpts(
            bit_offset=bit_offset,
            value=1 if value else 0,
            ttl_ms=ttl_ms,
            pinned=1 if pinned else 0,
        )
        prev = ctypes.c_uint8(0)
        self._check(self._lib.mtr_bit_set(self._handle, kb, kl, ctypes.byref(opts), ctypes.byref(prev)))
        return bool(prev.value)

    def bit_get(self, key: bytes | str, bit_offset: int) -> bool:
        kb, kl = _to_buf(key)
        val = ctypes.c_uint8(0)
        self._check(self._lib.mtr_bit_get(self._handle, kb, kl, bit_offset, ctypes.byref(val)))
        return bool(val.value)

    def bit_count(self, key: bytes | str, start_byte: int = 0, end_byte: int = -1) -> int:
        kb, kl = _to_buf(key)
        cnt = ctypes.c_uint64(0)
        self._check(self._lib.mtr_bit_count(self._handle, kb, kl, start_byte, end_byte, ctypes.byref(cnt)))
        return int(cnt.value)

    def bit_pos(self, key: bytes | str, bit: bool, start_byte: int = 0, end_byte: int = -1) -> Optional[int]:
        kb, kl = _to_buf(key)
        pos = ctypes.c_int64(-1)
        self._check(
            self._lib.mtr_bit_pos(self._handle, kb, kl, 1 if bit else 0, start_byte, end_byte, ctypes.byref(pos))
        )
        return None if pos.value < 0 else int(pos.value)

    def bit_mask(
        self,
        key: bytes | str,
        byte_offset: int,
        op: int,
        mask: bytes | bytearray,
        ttl_ms: int = 0,
        pinned: bool = False,
    ) -> BitMaskResult:
        kb, kl = _to_buf(key)
        mb, ml = _to_buf(mask)
        opts = _MtrBitMaskOpts(
            byte_offset=byte_offset,
            op=op,
            mask_ptr=mb,
            mask_len=ml,
            ttl_ms=ttl_ms,
            pinned=1 if pinned else 0,
        )
        raw = _MtrBitMaskResult()
        self._check(self._lib.mtr_bit_mask(self._handle, kb, kl, ctypes.byref(opts), ctypes.byref(raw)))
        prev = _extract_bytes(self._lib, raw.previous)
        cur = _extract_bytes(self._lib, raw.current)
        return BitMaskResult(previous=prev, current=cur, popcount=int(raw.popcount))

    def bit_op(
        self,
        op: int,
        dst_key: bytes | str,
        src_keys: list[bytes | str],
        ttl_ms: int = 0,
        pinned: bool = False,
    ) -> BitOpResult:
        dk, dl = _to_buf(dst_key)
        bufs = [_to_buf(k) for k in src_keys]
        n = len(bufs)
        ptrs = (ctypes.POINTER(ctypes.c_uint8) * n)(
            *[ctypes.cast(b, ctypes.POINTER(ctypes.c_uint8)) if b is not None else ctypes.POINTER(ctypes.c_uint8)() for b, _ in bufs]
        )
        lens = (ctypes.c_size_t * n)(*[l for _, l in bufs])
        opts = _MtrBitOpOpts(
            op=op,
            src_ptrs=ptrs,
            src_lens=lens,
            src_count=n,
            ttl_ms=ttl_ms,
            pinned=1 if pinned else 0,
        )
        raw = _MtrBitOpResult()
        self._check(self._lib.mtr_bit_op(self._handle, dk, dl, ctypes.byref(opts), ctypes.byref(raw)))
        return BitOpResult(byte_len=int(raw.byte_len), popcount=int(raw.popcount))
