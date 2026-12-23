package metatron

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestFrameCRC32CRoundtrip(t *testing.T) {
	var buf bytes.Buffer
	orig := frame{
		Header: frameHeader{
			Opcode:   OpSet,
			Flags:    FlagCRC32C,
			ReqID:    42,
			NsID:     7,
			ChunkSeq: 0,
		},
		Payload: []byte("hello metatron pure-go"),
	}
	if err := writeFrame(&buf, orig); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}
	got, err := readFrame(&buf)
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	if got.Header.Opcode != OpSet || got.Header.ReqID != 42 || got.Header.NsID != 7 {
		t.Fatalf("unexpected header: %+v", got.Header)
	}
	if !bytes.Equal(got.Payload, orig.Payload) {
		t.Fatalf("payload mismatch: %q", got.Payload)
	}
}

func TestHashesAndFencingToken(t *testing.T) {
	slot := RouteKeySlot(1, []byte("chronoa:emb:abc"))
	if slot >= ClusterSlots {
		t.Fatalf("slot out of range: %d", slot)
	}
	tok := EncodeFencingToken(5, 12345)
	if DecodeFencingEpoch(tok) != 5 {
		t.Fatalf("fencing epoch mismatch: %d", DecodeFencingEpoch(tok))
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestLiveMetatrondPureGoClient(t *testing.T) {
	binPath, err := filepath.Abs(filepath.Join("..", "..", "target", "release", "metatrond"))
	if err != nil {
		t.Fatalf("abs path: %v", err)
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Skipf("release metatrond binary not found at %s; skipping live e2e test", binPath)
	}

	tmpDir := t.TempDir()
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	cfgPath := filepath.Join(tmpDir, "metatron.toml")
	cfg := fmt.Sprintf(`node_id = 1
data_dir = %q
listen_addr = %q
uds_path = %q
root_password = "go-e2e-root-password"

[memory]
high_watermark_pct = 90
low_watermark_pct = 85
queue_reserve_pct = 10
kernel_commit_pct = 5
probe_interval_ms = 2000
default_ns_ram_mb = 128
default_ttl_ms = 300000

[observability]
log_format = "text"
log_level = "warn"
metrics_enabled = false
metrics_addr = "127.0.0.1:19432"
slow_query_ms = 50

[backup]
default_target = "local"
chunk_size_kb = 1024
chunk_timeout_ms = 30000
`, filepath.Join(tmpDir, "data"), addr, filepath.Join(tmpDir, "metatron.sock"))
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stderr bytes.Buffer
	cmd := exec.Command(binPath, "--config", cfgPath)
	cmd.Dir = tmpDir
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start metatrond: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	var admin *Client
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		admin, err = Connect(addr, SystemNsID, "root", "go-e2e-root-password")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if admin == nil {
		t.Fatalf("connect admin to %s failed: %v (stderr: %s)", addr, err, stderr.String())
	}
	defer admin.Close()

	if err := admin.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}

	// Namespace & RBAC
	if err := admin.NsCreate(NsCreateReq{
		Spec: NamespaceSpec{
			NsID:          1,
			Name:          "chronoa_test",
			Mode:          NamespaceDurable,
			RAMLimitBytes: 64 * 1024 * 1024,
			DefaultTTLMs:  300_000,
		},
		ReplicationMode:   ReplNone,
		ReplicationFactor: 1,
		DurablePartitions: 1,
	}); err != nil {
		t.Fatalf("NsCreate: %v", err)
	}
	appPass := "chronoa-app-pass"
	if err := admin.UserGrant("chronoa", &appPass, 1, PermAll); err != nil {
		t.Fatalf("UserGrant: %v", err)
	}
	nss, err := admin.NsList()
	if err != nil || len(nss) == 0 {
		t.Fatalf("NsList failed: %v (len=%d)", err, len(nss))
	}

	c, err := Connect(addr, 1, "chronoa", appPass)
	if err != nil {
		t.Fatalf("connect app: %v", err)
	}
	defer c.Close()

	// 1. KV + MSet/MGet + CAS + Incr + TTL/Touch
	if ok, err := c.Set([]byte("emb:doc1"), []byte("vec-bytes"), 60_000, false); err != nil || !ok {
		t.Fatalf("Set: ok=%v err=%v", ok, err)
	}
	val, found, err := c.Get([]byte("emb:doc1"))
	if err != nil || !found || string(val) != "vec-bytes" {
		t.Fatalf("Get: val=%q found=%v err=%v", val, found, err)
	}
	if ok, err := c.Cas([]byte("emb:doc1"), []byte("vec-bytes"), []byte("vec-v2"), 60_000); err != nil || !ok {
		t.Fatalf("Cas: ok=%v err=%v", ok, err)
	}
	if ok, err := c.MSet([]SetItem{
		{Key: []byte("k1"), Value: []byte("v1"), TTLMs: 60_000},
		{Key: []byte("k2"), Value: []byte("v2"), TTLMs: 60_000},
	}); err != nil || !ok {
		t.Fatalf("MSet: ok=%v err=%v", ok, err)
	}
	mvals, err := c.MGet([][]byte{[]byte("k1"), []byte("k2"), []byte("missing")})
	if err != nil || len(mvals) != 3 || string(mvals[0]) != "v1" || string(mvals[1]) != "v2" || mvals[2] != nil {
		t.Fatalf("MGet unexpected: %#v err=%v", mvals, err)
	}
	n, err := c.Incr([]byte("counter:hits"), 5, 60_000)
	if err != nil || n != 5 {
		t.Fatalf("Incr: n=%d err=%v", n, err)
	}
	ttl, err := c.TTL([]byte("counter:hits"))
	if err != nil || ttl <= 0 {
		t.Fatalf("TTL: %d err=%v", ttl, err)
	}
	if ok, err := c.Touch([]byte("counter:hits"), 120_000); err != nil || !ok {
		t.Fatalf("Touch: ok=%v err=%v", ok, err)
	}

	// 2. GCRA Rate Limit
	rl1, err := c.RateLimit([]byte("rl:github"), 2, 10_000, 1)
	if err != nil || !rl1.Allowed {
		t.Fatalf("RateLimit 1: %+v err=%v", rl1, err)
	}
	rl2, err := c.RateLimit([]byte("rl:github"), 2, 10_000, 1)
	if err != nil || !rl2.Allowed {
		t.Fatalf("RateLimit 2: %+v err=%v", rl2, err)
	}
	rl3, err := c.RateLimit([]byte("rl:github"), 2, 10_000, 1)
	if err != nil || rl3.Allowed {
		t.Fatalf("RateLimit 3 expected deny: %+v err=%v", rl3, err)
	}

	// 3. Fencing Lease
	l1, err := c.LeaseAcquire([]byte("leader:poller"), []byte("worker-a"), 15_000)
	if err != nil || !l1.Acquired || l1.FencingToken == 0 {
		t.Fatalf("LeaseAcquire: %+v err=%v", l1, err)
	}
	l2, err := c.LeaseAcquire([]byte("leader:poller"), []byte("worker-b"), 15_000)
	if err != nil || l2.Acquired {
		t.Fatalf("LeaseAcquire second owner expected fail: %+v err=%v", l2, err)
	}
	lr, err := c.LeaseRenew([]byte("leader:poller"), []byte("worker-a"), l1.FencingToken, 20_000)
	if err != nil || !lr.Acquired {
		t.Fatalf("LeaseRenew: %+v err=%v", lr, err)
	}
	if ok, err := c.LeaseRelease([]byte("leader:poller"), []byte("worker-a"), lr.FencingToken); err != nil || !ok {
		t.Fatalf("LeaseRelease: ok=%v err=%v", ok, err)
	}

	// 4. Compact Hash & Flat Sorted Set
	if ok, err := c.HSet([]byte("sync:veron"), []byte("head_sha"), []byte("6e231c6"), 60_000); err != nil || !ok {
		t.Fatalf("HSet: ok=%v err=%v", ok, err)
	}
	hv, ok, err := c.HGet([]byte("sync:veron"), []byte("head_sha"))
	if err != nil || !ok || string(hv) != "6e231c6" {
		t.Fatalf("HGet: %q ok=%v err=%v", hv, ok, err)
	}
	if ok, err := c.ZAdd([]byte("anomalies:veron"), 0.92, []byte("inc-9042"), 60_000); err != nil || !ok {
		t.Fatalf("ZAdd 1: ok=%v err=%v", ok, err)
	}
	if ok, err := c.ZAdd([]byte("anomalies:veron"), 0.45, []byte("inc-1001"), 60_000); err != nil || !ok {
		t.Fatalf("ZAdd 2: ok=%v err=%v", ok, err)
	}
	zr, err := c.ZRange([]byte("anomalies:veron"), 0, -1)
	if err != nil || len(zr) != 2 || string(zr[0].Member) != "inc-1001" || string(zr[1].Member) != "inc-9042" {
		t.Fatalf("ZRange: %+v err=%v", zr, err)
	}

	// 5. Hardware Bitmaps
	if _, err := c.BitSet([]byte("seen:commits"), 7, true, 60_000, false); err != nil {
		t.Fatalf("BitSet 7: %v", err)
	}
	if _, err := c.BitSet([]byte("seen:commits"), 15, true, 60_000, false); err != nil {
		t.Fatalf("BitSet 15: %v", err)
	}
	if b, err := c.BitGet([]byte("seen:commits"), 7); err != nil || !b {
		t.Fatalf("BitGet 7: %v err=%v", b, err)
	}
	if cnt, err := c.BitCount([]byte("seen:commits"), 0, -1); err != nil || cnt != 2 {
		t.Fatalf("BitCount: %d err=%v", cnt, err)
	}

	// 6. Cache-Integrated Work Queue (Enqueue -> Lease -> Ack with cached result -> Dedup Hit -> DLQ)
	enq, err := c.QEnqueue(QEnqueueReq{
		Queue:      "pr_review",
		DedupKey:   []byte("review:veron:6e231c6"),
		Priority:   PriorityHigh,
		MaxRetries: 1,
		Payload:    []byte(`{"repo":"veron","sha":"6e231c6"}`),
	})
	if err != nil || enq.DedupCacheHit || enq.JobID == 0 {
		t.Fatalf("QEnqueue: %+v err=%v", enq, err)
	}
	job, err := c.QLeaseJob("pr_review", 30_000)
	if err != nil || !job.HasJob || job.JobID != enq.JobID {
		t.Fatalf("QLeaseJob: %+v err=%v", job, err)
	}
	ack, err := c.QAck(QAckReq{
		Queue:        "pr_review",
		JobID:        job.JobID,
		FencingToken: job.FencingToken,
		Result:       []byte(`{"risk":0.12,"summary":"clean pure-go sdk"}`),
		ResultTTLMs:  60_000,
	})
	if err != nil || !ack.OK {
		t.Fatalf("QAck: %+v err=%v", ack, err)
	}
	// Re-enqueue with same dedup_key -> instant cache hit with 0 queue overhead!
	hit, err := c.QEnqueue(QEnqueueReq{
		Queue:      "pr_review",
		DedupKey:   []byte("review:veron:6e231c6"),
		Priority:   PriorityNormal,
		MaxRetries: 1,
		Payload:    []byte(`{"repo":"veron","sha":"6e231c6"}`),
	})
	if err != nil || !hit.DedupCacheHit || string(hit.CachedResult) != `{"risk":0.12,"summary":"clean pure-go sdk"}` {
		t.Fatalf("QEnqueue dedup cache hit failed: %+v err=%v", hit, err)
	}
	qs, err := c.QStats("pr_review")
	if err != nil || qs.Inflight != 0 {
		t.Fatalf("QStats: %+v err=%v", qs, err)
	}

	// 7. ClusterClient smoke on single-node topology
	cc, err := ConnectCluster([]string{addr}, 1, "chronoa", appPass)
	if err != nil {
		t.Fatalf("ConnectCluster: %v", err)
	}
	defer cc.Close()
	cv, ok, err := cc.Get([]byte("k1"))
	if err != nil || !ok || string(cv) != "v1" {
		t.Fatalf("ClusterClient.Get: %q ok=%v err=%v", cv, ok, err)
	}
}
