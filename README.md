# Metatron

**Metatron** is a share-nothing, Linux-kernel-native **In-RAM KV, Atomic Ephemeral State & Work Queue Engine** written in Rust (Edition 2024 / Rust 1.98).

It combines ultra-low-latency cache/state operations (KV, GCRA rate limiting, fencing leases, compact hashes, flat sorted sets, hardware-accelerated bitmasks/bitmaps) with a cache-integrated **Work Queue** (3 priorities, delayed execution, visibility timeout with fencing tokens, DLQ, and AI Agent `dedup_key` result caching) on a single lock-free per-core architecture.

## Key Capabilities

- **Share-Nothing Per-Core Runtime (100% Core Utilization):** Probes all host cores at boot (`boot_probe()`) and pins 1 `metatron-frontline-{i}` + 1 `metatron-logistics-{i}` (`SCHED_IDLE`) thread per core. No `--cores` flag.
- **Flat In-RAM Data Structures (Zero Locks, Zero Pointer-Chasing):**
  - `ShardTable`: Swiss-style 16-slot SSE2 SIMD hash table (`24B` `TableSlot`, lazy TTL check, incremental rehash).
  - `SlabArena`: 15 size classes (`32B, 64B, 96B, 128B, 192B, 256B, 384B, 512B..64KiB`) on `mmap` pages with `u64` free-bitmap (`tzcnt`) and `madvise(MADV_DONTNEED)` physical RSS reclamation.
  - `HierarchicalTimingWheel`: 5-level `1 ms` `CoreClock` wheel (`8+6+6+6+6 = 32` bits = 512 slots covering `49.71` days, zero division) shared by KV TTL, Queue delay, and Queue visibility timeout.
- **Deterministic Memory Governance:**
  - `LogisticsLane` monitors real cgroup v2 / `/proc/meminfo` usage with **90% → 85% hysteresis**: pauses new Cache admission at `>= 90%`, resumes at `<= 85%` as TTLs drain and `madvise(MADV_DONTNEED)` returns empty pages.
  - Strict per-`ns_id` RAM ceiling (`QuotaExceeded` on breach).
  - Dedicated **10% Reserved Queue Pool** (`queue_arena`) so Work Queues keep running even while Cache admission is paused under memory pressure.
- **Cache + Work Queue Synergy:** `Q_ENQUEUE` checks `dedup_key` in `ShardTable` first (0B queue overhead on cache hit); `Q_ACK` enforces monotonic `fencing_token` anti-zombie checks and optionally writes the job result directly into Cache.
- **Zero-`fork()` Durability & WAL Group Commit:** Per-namespace `Ephemeral` or `Durable` mode with per-core `io_uring` `IORING_REGISTER_BUFFERS` **WAL Group Commit** (amortizing `WriteFixed + linked Fsync` across up to 64 concurrent writes per core while preserving strict RPO = 0, with automatic POSIX downgrade) + in-RAM per-core chunked `zstd` backup/restore to local disk or S3-compatible storage (AWS SigV4). `Ephemeral` cache namespaces are automatically skipped during default backups.
- **Centralized Control Plane, Multi-Partition Durable & Smart Cluster SDK:** Self-contained Metadata Raft (`crates/cluster/raft`) on `ns_0` synchronizes centralized **Users/RBAC (`PermMask`)**, **Namespace Catalog**, **1024-slot `Ephemeral` SlotMap**, and **multi-partition `Durable` replication groups (`--partitions 1..=64` with round-robin primaries)** with zero external dependencies (no etcd/Consul) and zero Raft on the data hot path. `Ephemeral` cache namespaces remain strictly `RF = 1` (zero WAL/replication/backup; automatic slot reassignment on node failure), while `Durable` namespaces support optional `Async` / `SemiSync` parallel batched replication (`crates/cluster/repl`) with epoch-encoded monotonic `fencing_token`, self-fencing (`ReplFence`), and automatic zero-`fork()` `zstd` snapshot catch-up for rejoined replicas. `sdk/metatron-client` ships `MetatronClusterClient` (Rust + C ABI `MetatronClusterHandle`) with zero-hop `route_key_slot` routing, automatic `301 Moved` / `307 NotLeader` redirects, `ReadPreference::PreferReplica`, and multi-node `MGET`/`MSET` fan-out without `CROSSSLOT`.
- **Binary Wire `MTR1` (32B Header, 4 MiB Chunk Cap):** Zero RESP text parsing, 2-way chunked streaming, strict zero-fallback `ns_id` RBAC (`READ`, `WRITE`, `QUEUE`, `ADMIN`, `BACKUP`, `ANALYZE`, `PERF`), native `ANALYZE`/`PERF` PMU probes, SPSC log ring, optional HTTP `/metrics`, and standalone Polyglot SDK in `/sdk`.

## Workspace Layout

- **Binaries (`bins/`)**
  - `bins/server` (`metatron-server` / `metatrond`) — Server daemon (`SO_REUSEPORT` TCP/TLS, UDS admin, cluster peer transport, E2E suite).
  - `bins/ctl` (`metatron-ctl` / `metatronctl`) — Administrative & data CLI binary.
- **Foundation (`crates/foundation/`)**
  - `crates/foundation/core` (`metatron-core`) — Pure primitives (`libc` + `serde` only), `CoreClock` 1 ms, CRC32C, zero-div hashes, boot hardware probe.
  - `crates/foundation/config` (`metatron-config`) — Strict fail-fast `metatron.toml` parser.
  - `crates/foundation/identity` (`metatron-identity`) — `ns_0` RBAC store (`PBKDF2-HMAC-SHA256`, zero-fallback) & `vseal:v1:` secret sealing.
  - `crates/foundation/observability` (`metatron-observability`) — Per-core SPSC log ring, `CoreMetricsShard` + `/metrics`, static-dispatch `OpProbe` + PMU `PERF`, `SlowQueryRing`.
- **Storage & Per-Core Engine (`crates/storage/`)**
  - `crates/storage/mem` (`metatron-mem`) — `SlabArena` (`MADV_DONTNEED`), `ShardTable` (16-slot SIMD), `HierarchicalTimingWheel` (5-level 1 ms), `MemoryPressureMonitor`.
  - `crates/storage/wal` (`metatron-wal`) — Per-core WAL with fixed `CommitStagingRing` (`io_uring` / POSIX).
  - `crates/storage/engine` (`metatron-engine`) — Single-owner `CoreShard` (KV, GCRA Rate Limit, Fencing Lease, Compact Hash/ZSet, Flat Bitmask/Bitmap, WorkQueue, Snapshot/WAL Replay).
  - `crates/storage/backup` (`metatron-backup`) — Zero-`fork()` chunked `zstd` archive + S3 SigV4 client.
- **Cluster & Wire Protocol (`crates/cluster/`)**
  - `crates/cluster/wire` (`metatron-wire`) — `MTR1` 32B frame codec, chunked stream state machine, `MCTL` UDS codec.
  - `crates/cluster/raft` (`metatron-raft`) — Self-contained Sans-I/O Metadata Raft consensus (`ns_0` centralized RBAC, NsCatalog, 1024-slot map, Durable group epochs).
  - `crates/cluster/repl` (`metatron-repl`) — Lightweight Data Plane replication for `Durable` namespaces (`ReplBacklogRing`, zero-`fork()` `zstd` snapshot/delta streaming, `SemiSync`, `ReplFence`).
- **Simulation Testing (`crates/testing/`)**
  - `crates/testing/sim` (`metatron-sim`) — Deterministic Simulation Testing (DST) suite.
- **Standalone Polyglot SDK (`sdk/`)**
  - `sdk/` — Standalone native Rust client (`libmetatron_client` C ABI + `MetatronClusterClient`) and bindings for C11, C++20, Zig, Go, Python, Node.js, Java, and Rust.

## Quick Start

```bash
# Build binaries
cargo build --release --bin metatrond --bin metatronctl

# Run daemon (uses 100% of host CPU cores automatically)
./target/release/metatrond --config docs/metatron.example.toml

# Run CLI commands
./target/release/metatronctl --addr 127.0.0.1:7432 --ns 0 --user root --password change-me ping
./target/release/metatronctl --addr 127.0.0.1:7432 --ns 0 --user root --password change-me \
  ns create 1 app --mode durable --ram-mb 256 --default-ttl-ms 300000

# Run full verification harness (fmt, clippy, unit, DST, E2E, SDK)
./scripts/test_harness.sh --all
```
