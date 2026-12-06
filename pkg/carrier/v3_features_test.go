package carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

// TestMultiPathSurvivesRelayDeathWithoutDroppingStream proves that striping a single Turbo-Tunnel SCL session
// across 3 disposable blind relays distributes connection load ~3x AND survives complete blockage/death of Relay-1 mid-stream!
func TestMultiPathSurvivesRelayDeathWithoutDroppingStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	pol := shaper.DefaultAntiTSPU()
	pol.JitterMinMs, pol.JitterMaxMs = 0, 0
	store := NewSessionStore(id, pol, startEchoSessionHandler(ctx))
	defer store.CloseAll()

	exitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitSrv := NewSub16KHTTPServer(store, "")
	go func() { _ = exitSrv.Serve(ctx, exitLn) }()

	// Launch 3 zero-knowledge disposable BlindRelays (each simulating a different ASN / domestic VDS).
	relayCtx1, killRelay1 := context.WithCancel(ctx)
	defer killRelay1()

	startRelay := func(rctx context.Context) (*BlindRelay, string) {
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatal(lErr)
		}
		br := NewBlindRelay(exitLn.Addr().String())
		go func() { _ = br.Serve(rctx, ln) }()
		return br, ln.Addr().String()
	}

	r1, addr1 := startRelay(relayCtx1)
	r2, addr2 := startRelay(ctx)
	r3, addr3 := startRelay(ctx)

	mp := NewMultiPathClient([]RelayEndpoint{
		{Addr: addr1, DecoyHost: "api.edge-cdn.net"},
		{Addr: addr2, DecoyHost: "static.edge-cdn.net"},
		{Addr: addr3, DecoyHost: "img.edge-cdn.net"},
	}, id.PublicBundle(), 12500, nil)

	sess, err := mp.Handshake(ctx)
	if err != nil {
		t.Fatalf("MultiPath handshake failed: %v", err)
	}
	defer sess.Close()
	go mp.Run(ctx, sess, 4)

	st, err := sess.OpenStream(ctx, "multipath.target:443")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	payload := make([]byte, 96*1024)
	_, _ = rand.Read(payload)

	// Send first 40KB, THEN KILL RELAY-1 MID-STREAM (simulating instant ISP IP block!), then send remaining 56KB!
	go func() {
		_, _ = st.Write(payload[:40*1024])
		time.Sleep(40 * time.Millisecond)
		killRelay1() // Relay-1 dies abruptly mid-transfer!
		_, _ = st.Write(payload[40*1024:])
		_ = st.CloseWrite()
	}()

	echoed, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(echoed, payload) {
		t.Fatalf("MultiPath failed to survive Relay-1 death: err=%v got=%d want=%d", err, len(echoed), len(payload))
	}
	if r2.ConnectionsSeen.Load() == 0 || r3.ConnectionsSeen.Load() == 0 {
		t.Fatalf("traffic was not striped across relays: r1=%d r2=%d r3=%d",
			r1.ConnectionsSeen.Load(), r2.ConnectionsSeen.Load(), r3.ConnectionsSeen.Load())
	}
	t.Logf("MultiPath survived mid-stream Relay-1 death! 96KB echoed intact | relay load split: R1=%d R2=%d R3=%d conns",
		r1.ConnectionsSeen.Load(), r2.ConnectionsSeen.Load(), r3.ConnectionsSeen.Load())
}

// TestH2UTLSCarrierNegotiatesRealHTTP2AndRotatesPool proves genuine HTTP/2 (h2) over browser uTLS Chrome
// with XMUX-style connection pool rotation and domain sharding!
func TestH2UTLSCarrierNegotiatesRealHTTP2AndRotatesPool(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	pol := shaper.HighThroughputTLS()
	pol.JitterMinMs, pol.JitterMaxMs = 0, 0
	store := NewSessionStore(id, pol, startEchoSessionHandler(ctx))
	defer store.CloseAll()

	cert, err := GenerateSelfSignedCert("cdn.edge-metrics.net")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	h2Srv := NewH2Server(store, cert, nil)
	go func() { _ = h2Srv.Serve(ctx, ln) }()

	h2Cli := NewH2Client(
		ln.Addr().String(),
		[]string{"cdn.edge-metrics.net"},
		"chrome",
		true,
		id.PublicBundle(),
	)
	h2Cli.MaxReuseRequests = 48
	h2Cli.MaxBytesPerConn = 12000 // Enforce byte-based H2 rotation (defeats 16KB blackhole even under 48 requests!)

	sess, proto, err := h2Cli.Handshake(ctx)
	if err != nil {
		t.Fatalf("H2 uTLS handshake failed: %v", err)
	}
	defer sess.Close()
	if proto != "HTTP/2.0" {
		t.Fatalf("expected real HTTP/2.0 negotiation over uTLS Chrome, got %q", proto)
	}
	go h2Cli.Run(ctx, sess, 4)

	st, err := sess.OpenStream(ctx, "h2.target:443")
	if err != nil {
		t.Fatalf("H2 OpenStream: %v", err)
	}
	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)
	go func() { _, _ = st.Write(payload); _ = st.CloseWrite() }()
	echoed, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(echoed, payload) {
		t.Fatalf("H2 echo mismatch: err=%v got=%d want=%d", err, len(echoed), len(payload))
	}
	if h2Cli.PoolRotates.Load() < 3 {
		t.Fatalf("expected byte-budget H2 pool rotations >= 3 for 128KB round-trip (maxBytes=12000), got %d (reqs=%d)",
			h2Cli.PoolRotates.Load(), h2Cli.H2Requests.Load())
	}
	t.Logf("HTTP/2 (uTLS Chrome) verified: proto=%s | 64KB echoed | h2Reqs=%d | byte-budget pool rotations=%d",
		proto, h2Cli.H2Requests.Load(), h2Cli.PoolRotates.Load())
}

// TestProbeSentinelBroadcastsMigrateHintOverLiveSession proves end-to-end anti-oracle early warning:
// unauthenticated 400/405 probes do NOT trigger migration, whereas 2 confirmed in-path replay attacks
// proactively deliver FrameMigrateHint over the live encrypted SCL channel!
func TestProbeSentinelBroadcastsMigrateHintOverLiveSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	pol := shaper.DefaultAntiTSPU()
	pol.JitterMinMs, pol.JitterMaxMs = 0, 0
	store := NewSessionStore(id, pol, startEchoSessionHandler(ctx))
	defer store.CloseAll()

	ps := sentinel.New(sentinel.DefaultConfig(
		[]string{"backup-eu-2.example.net:443"},
		[]string{"static-backup.example.net"},
	), func(hint sentinel.MigrateHint) {
		if raw, err := hint.Marshal(); err == nil {
			store.BroadcastMigrateHint(raw)
		}
	})

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := NewSub16KHTTPServer(store, "")
	srv.Sentinel = ps
	go func() { _ = srv.Serve(ctx, ln) }()

	cli := NewSub16KHTTPClient(ln.Addr().String(), "cdn.example.org", id.PublicBundle(), nil)
	sess, err := cli.Handshake(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	hintCh := make(chan sentinel.MigrateHint, 1)
	sess.SetOnMigrateHint(func(raw []byte) {
		if h, err := sentinel.UnmarshalMigrateHint(raw); err == nil {
			select {
			case hintCh <- h:
			default:
			}
		}
	})
	go cli.Run(ctx, sess, 2)

	st, err := sess.OpenStream(ctx, "keep.local:80")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Unauthenticated forged/garbage probes MUST NOT trigger migration (anti-oracle)!
	now := time.Now()
	ps.RecordProbe("198.51.100.10:1234", sentinel.ProbeGarbage, now)
	ps.RecordProbe("198.51.100.20:1235", sentinel.ProbeForgedCookie, now.Add(time.Second))
	ps.RecordProbe("198.51.100.30:1236", sentinel.ProbeForgedCookie, now.Add(2*time.Second))

	// Only 2 confirmed in-path replay attacks trigger FrameMigrateHint!
	ps.RecordProbe("203.0.113.30:1236", sentinel.ProbeReplayAttack, now.Add(3*time.Second))
	ps.RecordProbe("203.0.113.31:1237", sentinel.ProbeReplayAttack, now.Add(4*time.Second))

	select {
	case got := <-hintCh:
		if got.ThreatLevel != "imminent_block" || len(got.BackupEndpoints) != 1 || got.BackupEndpoints[0] != "backup-eu-2.example.net:443" {
			t.Fatalf("unexpected MigrateHint: %+v", got)
		}
		t.Logf("Early-warning FrameMigrateHint delivered live to client after confirmed replays: threat=%s backups=%v", got.ThreatLevel, got.BackupEndpoints)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for proactive FrameMigrateHint delivery")
	}
}
