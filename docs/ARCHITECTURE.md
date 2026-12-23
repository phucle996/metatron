# Metatron Architecture

## 1. Execution & Threading Model

At startup, `metatrond` invokes `metatron_core::boot_probe()` to detect:
- Total CPU core count (`N`)
- SIMD ISA (`AVX-512` / `AVX2` / `SSE2` / `NEON` / `Scalar`)
- Kernel I/O capability (`io_uring` vs `POSIX` downgrade)

Each core `i` in `0..N-1` runs a pinned 1-to-1 thread pair:
- **`metatron-frontline-{i}`**: Uniquely owns `CoreShard` #`i` (`cache_arena`, `queue_arena`, `ShardTable`, `HierarchicalTimingWheel`, per-core `WalWriter`). Single-owner execution eliminates `Mutex`/`RwLock` contention on the hot path. Ticks `CoreClock` (1 ms) and advances the timing wheel continuously.
- **`metatron-logistics-{i}` (`SCHED_IDLE`)**: Drains the per-core 64B-aligned SPSC log ring to `stdout`/`stderr`, probes OS/cgroup memory usage (`sample_os()`), and handles background maintenance without stalling frontline latency.

Single-key operations route deterministically via `route_key_core(ns_id, key, N)` and queue operations via `route_queue_core(ns_id, queue_name, N)` using division-free Lemire range mapping.

## 2. Memory Layout & Pressure Governance

System/cgroup RAM is partitioned into three distinct budgets:
1. **~10% OS Headroom**: Reserved for Linux kernel, TCP/kTLS socket buffers, page cache, and `io_uring` SQ/CQ rings (enforced by the 90% high watermark).
2. **~10% Reserved Work Queue Pool (`queue_arena`)**: Protected slab arena for active jobs, in-flight state, delayed jobs, and DLQ — unaffected when cache admission pauses.
3. **~80% Dynamic Cache & State (`cache_arena`)**: Governed by two layers:
   - **Host 90% → 85% Hysteresis**: When OS/cgroup usage reaches `>= 90%`, `cache_admit` flips to `false` (new unpinned cache writes return `MemoryPressure`). When TTL expiration + `madvise(MADV_DONTNEED)` drops usage to `<= 85%`, `cache_admit` resumes.
   - **Per-Namespace Quota**: Each `ns_id` tracks exact live slab bytes and enforces `ram_limit_bytes` with immediate `QuotaExceeded`.

### Flat Data Structures
- **`ShardTable`**: Open-addressing 16-slot control groups probed via SSE2 `_mm_cmpeq_epi8` + `_mm_movemask_epi8`. Each `TableSlot` is `24` bytes (`ns_id`, `tag_flags`, `key_len`, packed 64-bit `SlabHandle` with 16-bit ABA generation, and `expire_ms`). Incremental resizing migrates 4 groups per write when load exceeds `87.5%`.
- **`SlabArena`**: 15 size classes (`32B, 64B, 96B, 128B, 192B, 256B, 384B, 512B..64KiB`) on `64KiB` `mmap` pages with a 2-level `u64` free-bitmap (`tzcnt`). Keys and values are co-located contiguously inside a single slot. Empty pages are reclaimed via `madvise(MADV_DONTNEED)`.
- **`HierarchicalTimingWheel`**: 5 power-of-2 levels at `1 ms` base tick (`8+6+6+6+6 = 32` bits = 512 slots covering `49.71` days + overflow bucket). Uses `CoreClock` with division-free reciprocal `ns -> ms` conversion.
- **Flat Bitmask / Bitmap (`EntryKind::Bitmap`)**: Contiguous little-endian bit arrays stored directly inside `SlabArena` (up to `4_000_000` bytes / `32_000_000` bits per key, bounded against accidental OOM). Supports `BIT_SET`, `BIT_GET`, `BIT_COUNT` (3-tier runtime SIMD dispatch: AVX-512 `vpopcntq` → 4× unrolled `POPCNT` → SWAR), `BIT_POS` (`u64::trailing_zeros` / `TZCNT`), atomic single-key `BIT_MASK` (`AND`/`OR`/`XOR`/`NOT`/`ANDNOT` with runtime AVX2 vectorization and in-place mutation), and multi-core fan-out `BIT_OP` (in-place overwrite on matching byte length, returning both `byte_len` and `popcount`).

## 3. Work Queue & Cache Synergy

Each `WorkQueue` owns:
- 3 priority ready rings (`High`, `Normal`, `Low`)
- Delayed jobs scheduled directly on `HierarchicalTimingWheel` (`TimerKind::QueueDelay`)
- In-flight jobs tracked with monotonic `fencing_token` and `TimerKind::QueueLease`
- DLQ ring for jobs exceeding `max_retries`

Synergy flow:
1. `Q_ENQUEUE` with `dedup_key` checks `ShardTable` (`cache_arena`) first. On hit, it returns `FLAG_DEDUP_CACHE_HIT` with the cached result immediately (0 bytes consumed in `queue_arena`).
2. `Q_LEASE_JOB` assigns a fresh `fencing_token` and schedules visibility expiry on the 1 ms timing wheel.
3. `Q_ACK` verifies `fencing_token` (rejecting stale zombie workers with `FencingMismatch`), releases the job from `queue_arena`, and caches `result` under `dedup_key` when `cache_admit` and namespace quota allow (or commits cleanly with `FLAG_CACHE_SKIPPED_PRESSURE` under pressure).

## 4. Durability, Backup & Security

- **WAL & Group Commit (`metatron-wal`, `metatron-server`):** Durable namespaces stage CRC32C-protected 24B-header records into a preallocated `CommitStagingRing` (`AlignedBuf`) and commit in per-core batches of up to 64 queued writes (or `192 KiB`) via a single `io_uring` `WriteFixed` + linked `Fsync(DATASYNC)` (with automatic POSIX `write_all_at` + `sync_data` downgrade). Ephemeral writes and reads with no pending WAL staging reply immediately with zero batching delay.
- **Backup (`metatron-backup`):** Zero-`fork()` per-core epoch snapshot export staged in bounded per-core RAM chunk buffers with timeout, compressed via `zstd`, assembled into a single `MTRB` binary archive (local or S3-compatible AWS SigV4).
- **Identity & Wire:** Strict zero-fallback per-`ns_id` authentication (`PBKDF2-HMAC-SHA256`), `vseal:v1:` ChaCha20-Poly1305 secret sealing, `MTR1` 32B LE frames (4 MiB chunk cap, 2-way chunked streaming), and `MCTL` UDS admin protocol.
- **Observability:** Per-core 64B-aligned SPSC log ring (`stdout`/`stderr`), 16-bucket `lzcnt` latency histogram with optional HTTP `/metrics`, bounded `SlowQueryRing`, and zero-cost static-dispatch `OpProbe` (`NoopProbe` on hot path; `ActiveOpProbe` + Linux `SYS_perf_event_open` PMU with `getrusage` fallback gated by `PermMask::ANALYZE` and `PermMask::PERF`).

## 5. Centralized Control Plane, Multi-Partition Durable & Smart Cluster SDK

When `[cluster] enabled = true` is configured in `metatron.toml`, `metatrond` runs a two-plane cluster architecture designed for **centralized user/RBAC & namespace governance** with zero Raft overhead on the data hot path:

1. **Control Plane (`metatron-raft` on `ns_0`):**
   - Self-contained Sans-I/O Raft consensus persisted atomically (`0600` + CRC32C) in `ns/0000/raft_state.bin` — no external etcd/Consul dependency.
   - Replicates **Users & RBAC (`PBKDF2-HMAC-SHA256` hashes + per-`ns_id` `PermMask`)**, **Namespace Catalog**, **Node Liveness**, a **1024-slot `Ephemeral` SlotMap**, and **per-`(ns_id, partition_id)` `Durable` replication groups** (`durable_partitions = 1..=64`, primaries spread round-robin across alive nodes).
   - Metadata mutations (`NS_CREATE`, `NS_DROP`, `USER_GRANT`, `USER_REVOKE`, `CLUSTER_JOIN`, `CLUSTER_LEAVE`, `CLUSTER_PROMOTE`) sent to followers return `307 NotLeader` with a leader hint.
2. **Data Plane (`metatron-repl`):**
   - **`NamespaceMode::Ephemeral` (Cache):** Strictly `RF = 1`, `ReplicationMode::None`, zero WAL, zero Backup, zero Replication. Requests hitting a non-owner node return `301 Moved` with `(topology_epoch, slot, target)`. On node failure, Metadata Raft reassigns its slots to live nodes immediately.
   - **`NamespaceMode::Durable` (Work Queue / Leases / Critical State):** Supports horizontal sharding across `1..=64` partitions (`--partitions`) and optional `RF = 2..3` (`Async` or `SemiSync`) primary-replica replication via `ReplBacklogRing` and automatic zero-`fork()` `zstd` snapshot/delta catch-up. During WAL Group Commit, batched `ReplAppend` frames are dispatched over TCP **in parallel with** local `io_uring` `fdatasync`, and `SemiSync` waits for the batch ACK before releasing client replies (RPO = 0). Replicas serve reads only when `FLAG_READ_REPLICA` is set. Failover/promotion bumps `term_epoch`, broadcasts `ReplFence` to fence the old primary, and encodes `fencing_token = (term_epoch << 40) | local_seq` to guarantee strict monotonicity across node failovers.
3. **Smart Cluster Client (`sdk/metatron-client`):**
   - `MetatronClusterClient` (and C ABI `MetatronClusterHandle`) fetches `CLUSTER_SLOTS` (including `durable_routes`), caches connections per node, computes `route_key_slot` locally for zero-hop routing, transparently follows `301 Moved` / `307 NotLeader` redirects, refreshes topology on dead nodes, supports `ReadPreference::PreferReplica`, and fans out `MGET`/`MSET` across nodes without `CROSSSLOT` errors.
