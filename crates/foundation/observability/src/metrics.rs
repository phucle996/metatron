use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use metatron_core::Result;
use serde::{Deserialize, Serialize};

pub const LATENCY_BUCKETS: usize = 16;

const LATENCY_BUCKET_BOUNDS_US: [u64; LATENCY_BUCKETS - 1] = [
    1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384,
];

#[inline]
pub const fn latency_bucket_index(us: u64) -> usize {
    if us <= 1 {
        return 0;
    }
    let bits = (64 - (us - 1).leading_zeros()) as usize;
    if bits >= LATENCY_BUCKETS {
        LATENCY_BUCKETS - 1
    } else {
        bits
    }
}

#[repr(C, align(64))]
pub struct CoreMetricsShard {
    pub kv_ops_total: AtomicU64,
    pub queue_ops_total: AtomicU64,
    pub dedup_cache_hits: AtomicU64,
    pub quota_exceeded_total: AtomicU64,
    pub cache_pressure_skips: AtomicU64,
    pub madvise_reclaimed_pages: AtomicU64,
    pub uring_commits: AtomicU64,
    pub errors_total: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub latency_buckets: [AtomicU64; LATENCY_BUCKETS],
    pub latency_sum_us: AtomicU64,
    pub latency_count: AtomicU64,
}

impl Default for CoreMetricsShard {
    fn default() -> Self {
        Self::new()
    }
}

impl CoreMetricsShard {
    pub const fn new() -> Self {
        Self {
            kv_ops_total: AtomicU64::new(0),
            queue_ops_total: AtomicU64::new(0),
            dedup_cache_hits: AtomicU64::new(0),
            quota_exceeded_total: AtomicU64::new(0),
            cache_pressure_skips: AtomicU64::new(0),
            madvise_reclaimed_pages: AtomicU64::new(0),
            uring_commits: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            latency_buckets: [const { AtomicU64::new(0) }; LATENCY_BUCKETS],
            latency_sum_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record_latency_us(&self, us: u64) {
        let idx = latency_bucket_index(us);
        self.latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.latency_sum_us.fetch_add(us, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub kv_ops_total: u64,
    pub queue_ops_total: u64,
    pub dedup_cache_hits: u64,
    pub quota_exceeded_total: u64,
    pub cache_pressure_skips: u64,
    pub madvise_reclaimed_pages: u64,
    pub uring_commits: u64,
    pub errors_total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub latency_buckets: [u64; LATENCY_BUCKETS],
    pub latency_sum_us: u64,
    pub latency_count: u64,
}

pub struct MetricsRegistry {
    shards: Box<[CoreMetricsShard]>,
}

impl MetricsRegistry {
    pub fn new(core_count: usize) -> Self {
        let count = core_count.max(1);
        let mut shards = Vec::with_capacity(count);
        for _ in 0..count {
            shards.push(CoreMetricsShard::new());
        }
        Self {
            shards: shards.into_boxed_slice(),
        }
    }

    #[inline]
    pub fn core_count(&self) -> usize {
        self.shards.len()
    }

    #[inline]
    pub fn shard(&self, core_id: usize) -> &CoreMetricsShard {
        &self.shards[core_id % self.shards.len()]
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut snap = MetricsSnapshot::default();
        for s in self.shards.iter() {
            snap.kv_ops_total += s.kv_ops_total.load(Ordering::Relaxed);
            snap.queue_ops_total += s.queue_ops_total.load(Ordering::Relaxed);
            snap.dedup_cache_hits += s.dedup_cache_hits.load(Ordering::Relaxed);
            snap.quota_exceeded_total += s.quota_exceeded_total.load(Ordering::Relaxed);
            snap.cache_pressure_skips += s.cache_pressure_skips.load(Ordering::Relaxed);
            snap.madvise_reclaimed_pages += s.madvise_reclaimed_pages.load(Ordering::Relaxed);
            snap.uring_commits += s.uring_commits.load(Ordering::Relaxed);
            snap.errors_total += s.errors_total.load(Ordering::Relaxed);
            snap.bytes_in += s.bytes_in.load(Ordering::Relaxed);
            snap.bytes_out += s.bytes_out.load(Ordering::Relaxed);
            snap.latency_sum_us += s.latency_sum_us.load(Ordering::Relaxed);
            snap.latency_count += s.latency_count.load(Ordering::Relaxed);
            for (dst, src) in snap
                .latency_buckets
                .iter_mut()
                .zip(s.latency_buckets.iter())
            {
                *dst += src.load(Ordering::Relaxed);
            }
        }
        snap
    }

    pub fn render_prometheus(&self) -> String {
        render_prometheus(self)
    }

    pub fn render_json(&self) -> String {
        render_json(self)
    }
}

pub fn render_prometheus(registry: &MetricsRegistry) -> String {
    let s = registry.snapshot();
    let mut out = String::with_capacity(2048);

    let _ = writeln!(out, "# TYPE metatron_kv_ops_total counter");
    let _ = writeln!(out, "metatron_kv_ops_total {}", s.kv_ops_total);
    let _ = writeln!(out, "# TYPE metatron_queue_ops_total counter");
    let _ = writeln!(out, "metatron_queue_ops_total {}", s.queue_ops_total);
    let _ = writeln!(out, "# TYPE metatron_dedup_cache_hits counter");
    let _ = writeln!(out, "metatron_dedup_cache_hits {}", s.dedup_cache_hits);
    let _ = writeln!(out, "# TYPE metatron_quota_exceeded_total counter");
    let _ = writeln!(
        out,
        "metatron_quota_exceeded_total {}",
        s.quota_exceeded_total
    );
    let _ = writeln!(out, "# TYPE metatron_cache_pressure_skips counter");
    let _ = writeln!(
        out,
        "metatron_cache_pressure_skips {}",
        s.cache_pressure_skips
    );
    let _ = writeln!(out, "# TYPE metatron_madvise_reclaimed_pages counter");
    let _ = writeln!(
        out,
        "metatron_madvise_reclaimed_pages {}",
        s.madvise_reclaimed_pages
    );
    let _ = writeln!(out, "# TYPE metatron_uring_commits counter");
    let _ = writeln!(out, "metatron_uring_commits {}", s.uring_commits);
    let _ = writeln!(out, "# TYPE metatron_errors_total counter");
    let _ = writeln!(out, "metatron_errors_total {}", s.errors_total);
    let _ = writeln!(out, "# TYPE metatron_bytes_in counter");
    let _ = writeln!(out, "metatron_bytes_in {}", s.bytes_in);
    let _ = writeln!(out, "# TYPE metatron_bytes_out counter");
    let _ = writeln!(out, "metatron_bytes_out {}", s.bytes_out);

    let _ = writeln!(out, "# TYPE metatron_op_latency_us histogram");
    let mut cumulative = 0u64;
    for (idx, bound) in LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
        cumulative += s.latency_buckets[idx];
        let _ = writeln!(
            out,
            "metatron_op_latency_us_bucket{{le=\"{bound}\"}} {cumulative}"
        );
    }
    cumulative += s.latency_buckets[LATENCY_BUCKETS - 1];
    let _ = writeln!(
        out,
        "metatron_op_latency_us_bucket{{le=\"+Inf\"}} {cumulative}"
    );
    let _ = writeln!(out, "metatron_op_latency_us_sum {}", s.latency_sum_us);
    let _ = writeln!(out, "metatron_op_latency_us_count {}", s.latency_count);

    out
}

pub fn render_json(registry: &MetricsRegistry) -> String {
    let s = registry.snapshot();
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        "{{\"kv_ops_total\":{},\"queue_ops_total\":{},\"dedup_cache_hits\":{},\"quota_exceeded_total\":{},\"cache_pressure_skips\":{},\"madvise_reclaimed_pages\":{},\"uring_commits\":{},\"errors_total\":{},\"bytes_in\":{},\"bytes_out\":{},\"latency_sum_us\":{},\"latency_count\":{},\"latency_buckets\":[",
        s.kv_ops_total,
        s.queue_ops_total,
        s.dedup_cache_hits,
        s.quota_exceeded_total,
        s.cache_pressure_skips,
        s.madvise_reclaimed_pages,
        s.uring_commits,
        s.errors_total,
        s.bytes_in,
        s.bytes_out,
        s.latency_sum_us,
        s.latency_count
    );
    for (idx, val) in s.latency_buckets.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{val}");
    }
    out.push_str("]}");
    out
}

pub struct MetricsHttpHandle {
    pub local_addr: SocketAddr,
    join: Option<JoinHandle<()>>,
}

impl MetricsHttpHandle {
    pub fn join(mut self) {
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

pub fn spawn_metrics_http_server_if_enabled(
    metrics_enabled: bool,
    addr: &str,
    registry: Arc<MetricsRegistry>,
    stop_flag: Arc<AtomicBool>,
) -> Result<Option<MetricsHttpHandle>> {
    if !metrics_enabled {
        return Ok(None);
    }
    Ok(Some(spawn_metrics_http_server(addr, registry, stop_flag)?))
}

pub fn spawn_metrics_http_server(
    addr: &str,
    registry: Arc<MetricsRegistry>,
    stop_flag: Arc<AtomicBool>,
) -> Result<MetricsHttpHandle> {
    let listener = TcpListener::bind(addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let join = thread::Builder::new()
        .name("metatron-metrics".into())
        .spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => handle_metrics_conn(stream, &registry),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        })?;

    Ok(MetricsHttpHandle {
        local_addr,
        join: Some(join),
    })
}

fn handle_metrics_conn(mut stream: TcpStream, registry: &MetricsRegistry) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let mut req = [0u8; 1024];
    let Ok(n) = stream.read(&mut req) else {
        return;
    };
    if n == 0 {
        return;
    }

    let first_line = std::str::from_utf8(&req[..n])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("");

    let (status, content_type, body) = match path {
        "/metrics" => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            render_prometheus(registry),
        ),
        "/metrics.json" | "/stats" => ("200 OK", "application/json", render_json(registry)),
        "/healthz" => ("200 OK", "text/plain", "ok\n".to_string()),
        _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
    };

    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}
