use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use metatron_core::NsId;

use crate::{
    ANALYZE_REPORT_WIRE_LEN, ActiveOpProbe, AnalyzeReport, CoreMetricsShard, LOG_RING_SLOTS,
    LogEntry, LogFormat, LogLevel, MetricsRegistry, NoopProbe, OpProbe, PmuMode, SLOW_LOG_CAPACITY,
    SlowQueryRing, drain_to_writers, latency_bucket_index, log_channel, render_json,
    render_prometheus, spawn_metrics_http_server, spawn_metrics_http_server_if_enabled,
};

#[test]
fn log_ring_drain() {
    assert_eq!(std::mem::align_of::<LogEntry>(), 64);

    let (prod, cons) = log_channel();
    assert!(prod.try_log(LogLevel::Debug, 0, "dbg"));
    assert!(prod.try_log(LogLevel::Info, 1, "inf"));
    assert!(prod.try_log(LogLevel::Warn, 2, "wrn"));
    assert!(prod.try_log_fmt(LogLevel::Error, 3, format_args!("err={}", 42)));

    let mut out = Vec::new();
    let mut err = Vec::new();
    let n = drain_to_writers(&cons, LogFormat::Text, &mut out, &mut err).expect("drain text");
    assert_eq!(n, 4);
    let out_s = String::from_utf8(out).expect("utf8 out");
    let err_s = String::from_utf8(err).expect("utf8 err");
    assert!(out_s.contains("[DEBUG]") && out_s.contains("[INFO]"));
    assert!(!out_s.contains("[WARN]") && !out_s.contains("[ERROR]"));
    assert!(err_s.contains("[WARN]") && err_s.contains("[ERROR]") && err_s.contains("err=42"));

    assert!(prod.try_log(LogLevel::Info, 0, "quote\"line\nend"));
    let mut jout = Vec::new();
    let mut jerr = Vec::new();
    let n2 = cons
        .drain_to_writers(LogFormat::Json, &mut jout, &mut jerr)
        .expect("drain json");
    assert_eq!(n2, 1);
    let js = String::from_utf8(jout).expect("utf8 json");
    assert!(js.contains("quote\\\"line\\nend"));

    for _ in 0..LOG_RING_SLOTS {
        assert!(prod.try_log(LogLevel::Info, 0, "fill"));
    }
    assert!(!prod.try_log(LogLevel::Info, 0, "overflow"));
    assert_eq!(prod.dropped(), 1);
}

#[test]
fn metrics_histogram_and_http() {
    assert_eq!(std::mem::align_of::<CoreMetricsShard>(), 64);
    assert_eq!(latency_bucket_index(0), 0);
    assert_eq!(latency_bucket_index(1), 0);
    assert_eq!(latency_bucket_index(2), 1);
    assert_eq!(latency_bucket_index(4), 2);
    assert_eq!(latency_bucket_index(5), 3);
    assert_eq!(latency_bucket_index(16384), 14);
    assert_eq!(latency_bucket_index(16385), 15);
    assert_eq!(latency_bucket_index(u64::MAX), 15);

    let reg = Arc::new(MetricsRegistry::new(2));
    reg.shard(0).kv_ops_total.fetch_add(10, Ordering::Relaxed);
    reg.shard(1).kv_ops_total.fetch_add(5, Ordering::Relaxed);
    reg.shard(1).uring_commits.fetch_add(3, Ordering::Relaxed);
    reg.shard(0).record_latency_us(4);
    reg.shard(1).record_latency_us(20_000);

    let prom = render_prometheus(&reg);
    assert!(prom.contains("metatron_kv_ops_total 15"));
    assert!(prom.contains("metatron_uring_commits 3"));
    assert!(prom.contains("metatron_op_latency_us_bucket{le=\"4\"} 1"));
    assert!(prom.contains("metatron_op_latency_us_bucket{le=\"+Inf\"} 2"));
    assert!(prom.contains("metatron_op_latency_us_count 2"));

    let json = render_json(&reg);
    assert!(json.contains("\"kv_ops_total\":15"));
    assert!(json.contains("\"latency_count\":2"));

    let stop = Arc::new(AtomicBool::new(false));
    let disabled = spawn_metrics_http_server_if_enabled(
        false,
        "127.0.0.1:0",
        Arc::clone(&reg),
        Arc::clone(&stop),
    )
    .expect("disabled ok");
    assert!(disabled.is_none());

    let handle = spawn_metrics_http_server("127.0.0.1:0", Arc::clone(&reg), Arc::clone(&stop))
        .expect("spawn http");
    let mut conn = TcpStream::connect(handle.local_addr).expect("connect metrics");
    conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .expect("write req");
    let mut resp = String::new();
    conn.read_to_string(&mut resp).expect("read resp");
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("metatron_kv_ops_total 15"));

    stop.store(true, Ordering::Relaxed);
    handle.join();
}

#[test]
fn probe_and_report_codec() {
    assert_eq!(std::mem::size_of::<NoopProbe>(), 0);
    let mut noop = NoopProbe;
    noop.add_simd_probe_steps(3);
    assert!(noop.finish().is_none());

    let mut shallow = ActiveOpProbe::shallow(2);
    shallow.mark_cross_core_hop();
    shallow.add_simd_probe_steps(4);
    shallow.add_slab_alloc_bytes(128);
    shallow.set_cache_admit(true);
    shallow.set_dedup_hit(true);
    shallow.add_wal_commit_us(19);
    let rep = shallow.finish().expect("shallow report");
    assert!(!rep.mode_perf);
    assert_eq!(rep.owner_core, 2);
    assert!(rep.cross_core_hop);
    assert_eq!(rep.simd_probe_steps, 4);
    assert_eq!(rep.slab_alloc_bytes, 128);
    assert!(rep.cache_admit);
    assert!(rep.dedup_hit);
    assert_eq!(rep.wal_commit_us, 19);
    assert_eq!(rep.pmu_mode, PmuMode::Disabled);

    let wire = rep.encode();
    assert_eq!(wire.len(), ANALYZE_REPORT_WIRE_LEN);
    let decoded = AnalyzeReport::decode(&wire).expect("decode report");
    assert_eq!(decoded, rep);
    let text = decoded.format_text();
    assert!(text.contains("mode=SHALLOW") && text.contains("owner_core=2"));

    let mut perf = ActiveOpProbe::perf(1);
    perf.add_simd_probe_steps(1);
    let prep = perf.finish_report();
    assert!(prep.mode_perf);
    assert!(matches!(
        prep.pmu_mode,
        PmuMode::HwPmu | PmuMode::RusageFallback
    ));
}

#[test]
fn slowlog_ring_order() {
    let mut ring = SlowQueryRing::new(100);
    assert!(!ring.record(NsId(1), 0, 0x20, 50, b"fast"));
    assert!(ring.is_empty());

    for i in 0..(SLOW_LOG_CAPACITY + 10) {
        let key = format!("k{i}");
        assert!(ring.record(NsId(1), 0, 0x21, 100 + i as u64, key.as_bytes()));
    }
    assert_eq!(ring.len(), SLOW_LOG_CAPACITY);
    let recent = ring.recent(3);
    assert_eq!(recent.len(), 3);
    assert_eq!(recent[0].key_preview, format!("k{}", SLOW_LOG_CAPACITY + 9));
    assert_eq!(recent[1].key_preview, format!("k{}", SLOW_LOG_CAPACITY + 8));
    assert_eq!(recent[2].key_preview, format!("k{}", SLOW_LOG_CAPACITY + 7));
}
