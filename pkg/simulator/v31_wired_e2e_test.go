package simulator

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/probe"
	"github.com/mirage-vpn/mirage/pkg/proxy"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
)

func reserveLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// TestMultiUserRevocationEndToEndEnforcedOnServer proves TRUE zero-downtime runtime revocation via loopback Admin API:
//  1. Non-loopback AdminListen (e.g. 0.0.0.0) is strictly refused on startup.
//  2. Unauthorized Admin API requests receive HTTP 401.
//  3. Multi-user server strictly rejects 32B shared group PSK tokens.
//  4. Alice and Bob authenticate with personal 40B tokens and transfer real traffic.
//  5. Calling POST /v1/users/revoke over HTTP IMMEDIATELY kills Alice's active session without restarting the server,
//     blocks her reconnect, while Bob continues uninterrupted; POST /v1/users/add provisions Charlie live!
func TestMultiUserRevocationEndToEndEnforcedOnServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, err := startLocalTCPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	// 1. Verify non-loopback AdminListen is strictly rejected!
	badSrv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:    idCfg,
		AdminListen: "0.0.0.0:19090",
		AdminToken:  "valid-long-admin-token-123456",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := badSrv.Start(ctx); err == nil {
		t.Fatal("SECURITY HOLE: server allowed binding Admin API to non-loopback 0.0.0.0!")
	}

	reg := mcrypto.NewUserRegistry()
	alice, _ := reg.AddUser("alice")
	bob, _ := reg.AddUser("bob")

	srvAddr := reserveLocalAddr(t)
	adminAddr := reserveLocalAddr(t)
	const adminToken = "mirage-v32-super-secret-admin-token"

	srv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AdminListen:         adminAddr,
		AdminToken:          adminToken,
		AllowPrivateTargets: true,
		Users: []mcrypto.UserConfig{
			{IDHex: hex.EncodeToString(alice.ID[:]), Label: "alice", Secret: base64.StdEncoding.EncodeToString(alice.Secret)},
			{IDHex: hex.EncodeToString(bob.ID[:]), Label: "bob", Secret: base64.StdEncoding.EncodeToString(bob.Secret)},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(100 * time.Millisecond)

	httpCli := &http.Client{Timeout: 4 * time.Second}

	// 2. Unauthorized Admin API request MUST return 401.
	unauthReq, _ := http.NewRequest(http.MethodGet, "http://"+adminAddr+"/v1/users", nil)
	unauthReq.Header.Set("Authorization", "Bearer wrong-token")
	unauthResp, err := httpCli.Do(unauthReq)
	if err != nil {
		t.Fatalf("admin API unreachable: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for wrong admin token, got %d", unauthResp.StatusCode)
	}

	// 3. Rogue client using ONLY shared group PSK MUST be strictly rejected!
	groupOnlyCli, err := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := groupOnlyCli.Connect(ctx); err == nil {
		t.Fatal("SECURITY HOLE: multi-user server accepted shared 32B group PSK token!")
	}

	// 4. Alice and Bob connect with their personal 40B credentials.
	aliceCli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		Workers:     2,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
		UserIDHex:   hex.EncodeToString(alice.ID[:]),
		UserSecret:  base64.StdEncoding.EncodeToString(alice.Secret),
	}, nil)
	aliceSess, err := aliceCli.Connect(ctx)
	if err != nil {
		t.Fatalf("Alice personal auth failed: %v", err)
	}
	defer aliceSess.Close()

	bobCli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		Workers:     2,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
		UserIDHex:   hex.EncodeToString(bob.ID[:]),
		UserSecret:  base64.StdEncoding.EncodeToString(bob.Secret),
	}, nil)
	bobSess, err := bobCli.Connect(ctx)
	if err != nil {
		t.Fatalf("Bob personal auth failed: %v", err)
	}
	defer bobSess.Close()

	stA, err := aliceSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("Alice OpenStream before revoke: %v", err)
	}
	go func() { _, _ = stA.Write([]byte("hello-alice")); _ = stA.CloseWrite() }()
	gotA, _ := io.ReadAll(stA)
	if string(gotA) != "hello-alice" {
		t.Fatalf("Alice echo mismatch: %q", gotA)
	}

	// 5. LIVE RUNTIME REVOKE via HTTP Admin API (zero server restart!).
	revokeBody, _ := json.Marshal(map[string]string{"id_hex": hex.EncodeToString(alice.ID[:])})
	revReq, _ := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/v1/users/revoke", bytes.NewReader(revokeBody))
	revReq.Header.Set("Authorization", "Bearer "+adminToken)
	revReq.Header.Set("Content-Type", "application/json")
	revResp, err := httpCli.Do(revReq)
	if err != nil {
		t.Fatalf("POST /v1/users/revoke failed: %v", err)
	}
	var revRes struct {
		KilledSessions int `json:"killed_sessions"`
	}
	_ = json.NewDecoder(revResp.Body).Decode(&revRes)
	_ = revResp.Body.Close()
	if revResp.StatusCode != 200 || revRes.KilledSessions != 1 {
		t.Fatalf("expected HTTP 200 and killed_sessions=1 from Admin API, got status=%d killed=%d", revResp.StatusCode, revRes.KilledSessions)
	}

	if _, err := aliceCli.Connect(ctx); err == nil {
		t.Fatal("SECURITY HOLE: revoked user Alice was able to reconnect!")
	}

	// Bob MUST still work cleanly without interruption!
	stB, err := bobSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("Bob OpenStream after Alice runtime revoke failed: %v", err)
	}
	go func() { _, _ = stB.Write([]byte("hello-bob-zero-downtime")); _ = stB.CloseWrite() }()
	gotB, _ := io.ReadAll(stB)
	if string(gotB) != "hello-bob-zero-downtime" {
		t.Fatalf("Bob echo mismatch: %q", gotB)
	}

	// 6. Dynamically add Charlie via POST /v1/users/add and verify live authentication without restart!
	addReq, _ := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/v1/users/add", strings.NewReader(`{"label":"charlie-live"}`))
	addReq.Header.Set("Authorization", "Bearer "+adminToken)
	addReq.Header.Set("Content-Type", "application/json")
	addResp, err := httpCli.Do(addReq)
	if err != nil {
		t.Fatalf("POST /v1/users/add failed: %v", err)
	}
	var added struct {
		IDHex  string `json:"id_hex"`
		Secret string `json:"secret"`
	}
	_ = json.NewDecoder(addResp.Body).Decode(&added)
	_ = addResp.Body.Close()
	if addResp.StatusCode != 200 || added.IDHex == "" || added.Secret == "" {
		t.Fatalf("expected valid newly provisioned user from /v1/users/add, got status=%d %+v", addResp.StatusCode, added)
	}
	charlieCli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		Workers:     1,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
		UserIDHex:   added.IDHex,
		UserSecret:  added.Secret,
	}, nil)
	charlieSess, err := charlieCli.Connect(ctx)
	if err != nil {
		t.Fatalf("dynamically added Charlie failed to connect: %v", err)
	}
	_ = charlieSess.Close()

	t.Logf("[E2E 1 - Runtime Admin Revoke & Add] PASSED! 0.0.0.0 refused; 401 enforced; HTTP revoke killed=%d (zero downtime for Bob); Charlie added live!", revRes.KilledSessions)
}

// TestLiveBinaryThresholdCalibrationAgainstRealServer proves:
//  1. AutoProbeThreshold discovers a non-standard 24KB ISP blackhole live with retry + idle stall detection.
//  2. Stealth wire format: ZERO telltale markers (?cal=1, X-Probe-Size, abcdefghij) in plain HTTP probes!
//  3. Subsequent 64KB echo passes with ZERO post-calibration blackhole drops.
func TestLiveBinaryThresholdCalibrationAgainstRealServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, err := startLocalTCPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	srvAddr := reserveLocalAddr(t)
	srv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	// Non-standard 24 KB (24,576 B) blackhole + wire capture to verify zero plain-HTTP probe signatures!
	cfg24K := StrictTSPUConfig()
	cfg24K.SaturationBytes = 24576
	cfg24K.CaptureBodiesForAudit = true
	tspu24K := NewTSPUSimulator(srvAddr, cfg24K)
	tspuLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = tspu24K.ServeTCP(ctx, tspuLn) }()

	cli, err := proxy.NewClient(proxy.ClientConfig{
		CarrierMode:        "sub16k-http",
		ServerAddr:         tspuLn.Addr().String(),
		DecoyHost:          "cdn.example.org",
		AutoProbeThreshold: true,
		Workers:            4,
		PSK:                idCfg.PSK,
		X25519Pub:          idCfg.X25519Pub,
		MLKEMPub:           idCfg.MLKEMPub,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cli.ProbeConfig = &probe.Config{
		MinBytes:       4096,
		MaxBytes:       131072,
		Precision:      2048,
		SafetyMargin:   0.20,
		RetriesPerStep: 2,
		StallTimeout:   350 * time.Millisecond,
		MaxTrialTime:   8 * time.Second,
	}

	sess, err := cli.Connect(ctx)
	if err != nil {
		t.Fatalf("Calibrating Connect failed: %v", err)
	}
	defer sess.Close()

	pr := cli.LastProbe
	if !pr.HasDownlinkLimit || pr.SafeDownlinkBudget < 15000 || pr.SafeDownlinkBudget >= 24576 {
		t.Fatalf("expected live binary search to discover ~24KB limit (-> safe 15-21KB), got %+v", pr)
	}

	// Stealth wire audit: ZERO telltale calibration strings on the wire!
	for _, raw := range tspu24K.CapturedRawRequests() {
		if bytes.Contains(raw, []byte("cal=1")) ||
			bytes.Contains(raw, []byte("X-Probe-Size")) ||
			bytes.Contains(raw, []byte("abcdefghij")) {
			t.Fatalf("STEALTH VIOLATION: plain-HTTP calibration leaked telltale marker in request: %q", string(raw[:min(len(raw), 240)]))
		}
	}

	dropsBeforeData := tspu24K.Stats().Saturation16KBDrops
	st, err := sess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)
	go func() { _, _ = st.Write(payload); _ = st.CloseWrite() }()
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch after live calibration: err=%v got=%d", err, len(got))
	}
	dropsDuringData := tspu24K.Stats().Saturation16KBDrops - dropsBeforeData
	if dropsDuringData != 0 {
		t.Fatalf("expected 0 saturation drops during data transfer after calibration, got %d", dropsDuringData)
	}
	t.Logf("[E2E 2 - Stealth Binary Probe]  PASSED! Discovered %s (0 telltale markers on wire, 0 post-cal drops!)", pr.Summary())
}

// TestCalibrationDoesNotMisclassifySlowLinkAsBlackhole proves that a slow mobile/LTE link
// (128 KB transfer taking ~1.5s, exceeding the old 900ms total timeout!) is NOT mistaken for a DPI blackhole
// because progressDeadlineConn resets the idle stall timer on every chunk of real forward progress.
func TestCalibrationDoesNotMisclassifySlowLinkAsBlackhole(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	srvAddr := reserveLocalAddr(t)
	srv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	// Slow link (NO blackhole!): 45ms per 4KB -> 128KB takes ~1.45s (> old 900ms flat timeout!).
	slowCfg := TSPUConfig{
		Enable16KBSaturation:   false,
		EnableHighEntropyBlock: true,
		ThrottlePer4KB:         45 * time.Millisecond,
	}
	slowTSPU := NewTSPUSimulator(srvAddr, slowCfg)
	slowLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = slowTSPU.ServeTCP(ctx, slowLn) }()

	cli, err := proxy.NewClient(proxy.ClientConfig{
		CarrierMode:        "sub16k-http",
		ServerAddr:         slowLn.Addr().String(),
		DecoyHost:          "cdn.example.org",
		AutoProbeThreshold: true,
		Workers:            2,
		PSK:                idCfg.PSK,
		X25519Pub:          idCfg.X25519Pub,
		MLKEMPub:           idCfg.MLKEMPub,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cli.ProbeConfig = &probe.Config{
		MinBytes:       4096,
		MaxBytes:       131072,
		Precision:      4096,
		RetriesPerStep: 2,
		StallTimeout:   600 * time.Millisecond, // Shorter than total transfer time (1.45s), longer than 45ms/chunk!
		MaxTrialTime:   10 * time.Second,
	}

	start := time.Now()
	sess, err := cli.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect over slow link failed: %v", err)
	}
	defer sess.Close()
	elapsed := time.Since(start)

	pr := cli.LastProbe
	if !pr.RecommendKeepAlive || pr.HasDownlinkLimit || pr.HasUplinkLimit || pr.ProbesExecuted != 2 {
		t.Fatalf("FALSE POSITIVE BLACKHOLE on slow link! Got %+v (elapsed=%v)", pr, elapsed)
	}
	if elapsed < 2000*time.Millisecond {
		t.Fatalf("expected slow-link down+up 128KB calibration to take >2.0s (proving progressDeadlineConn outlasted StallTimeout=600ms), got %v", elapsed)
	}
	t.Logf("[E2E 3 - Slow Link No False BH] PASSED! Slow 128KB link finished in %v (> 600ms stall timeout) -> %s", elapsed.Round(time.Millisecond), pr.Summary())
}

// TestCollectiveASNOracleAndProbeSentinelMigrationEndToEnd proves:
//  A1. Single-user reconnects CANNOT bypass the ASNOracle quorum=2 rule.
//  A2. Two distinct authenticated multi-user accounts (Alice & Bob) on AS8359 run real calibration + real traffic ->
//      wireSessionHooks AUTOMATICALLY emits real telemetry FrameASNReport (no fake connect-time constants!) ->
//      Charlie joining on AS8359 without calibration AUTOMATICALLY receives collective FrameMorphUpdate!
//  B1. MultiPath client reacts to ProbeSentinel confirmed-replay FrameMigrateHint -> switches Relay-A -> Relay-B.
//  B2. Regular Sub16K-HTTP client reacts to operator manual POST /v1/migrate via Admin API -> switches Relay-A -> Relay-B!
func TestCollectiveASNOracleAndProbeSentinelMigrationEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, err := startLocalTCPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	const testASN uint32 = 8359

	// --- Part A1: Verify single-user reconnects CANNOT forge ASNOracle quorum ---
	{
		idSU, _ := mcrypto.GenerateServerIdentity()
		idSUCfg := idSU.ExportConfig()
		suAddr := reserveLocalAddr(t)
		suSrv, _ := proxy.NewServer(proxy.ServerConfig{
			Identity:            idSUCfg,
			HTTPListen:          suAddr,
			AllowPrivateTargets: true,
		}, nil)
		suCtx, suCancel := context.WithCancel(ctx)
		go func() { _ = suSrv.Start(suCtx) }()
		time.Sleep(60 * time.Millisecond)

		for i := 0; i < 2; i++ {
			c, _ := proxy.NewClient(proxy.ClientConfig{
				CarrierMode: "sub16k-http",
				ServerAddr:  suAddr,
				DecoyHost:   "cdn.example.org",
				ClientASN:   testASN,
				Workers:     2,
				PSK:         idSUCfg.PSK,
				X25519Pub:   idSUCfg.X25519Pub,
				MLKEMPub:    idSUCfg.MLKEMPub,
			}, nil)
			s, err := c.Connect(suCtx)
			if err != nil {
				t.Fatalf("single-user connect %d: %v", i, err)
			}
			_ = s.SendASNReport([]byte(`{"asn":8359,"strategy_name":"spoof","carrier_mode":"sub16k-http","measured_down_limit":10000,"success":true,"rtt_ms":20}`))
			st, _ := s.OpenStream(suCtx, echoAddr)
			if st != nil {
				_, _ = st.Write([]byte("ping"))
				_ = st.Close()
			}
			time.Sleep(100 * time.Millisecond)
			_ = s.Close()
		}
		if rec, ok := suSrv.ASNOracle.Recommend(testASN); ok {
			t.Fatalf("SECURITY HOLE: single-user reconnects bypassed ASNOracle quorum=2! rec=%+v", rec)
		}
		suCancel()
	}

	// --- Part A2 + B1 + B2: Multi-user server with Admin API + 20KB TSPU + Relay-A & Relay-B ---
	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	reg := mcrypto.NewUserRegistry()
	alice, _ := reg.AddUser("alice")
	bob, _ := reg.AddUser("bob")
	charlie, _ := reg.AddUser("charlie")

	srvAddr := reserveLocalAddr(t)
	adminAddr := reserveLocalAddr(t)
	const adminToken = "mirage-v32-migrate-admin-token-99"

	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	relayA := carrier.NewBlindRelay(srvAddr)
	go func() { _ = relayA.Serve(ctx, lnA) }()

	lnB, _ := net.Listen("tcp", "127.0.0.1:0")
	relayB := carrier.NewBlindRelay(srvAddr)
	go func() { _ = relayB.Serve(ctx, lnB) }()

	srv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AdminListen:         adminAddr,
		AdminToken:          adminToken,
		AllowPrivateTargets: true,
		BackupEndpoints:     []string{lnB.Addr().String()},
		BackupDomains:       []string{"backup-cdn.example.org"},
		Users: []mcrypto.UserConfig{
			{IDHex: hex.EncodeToString(alice.ID[:]), Label: "alice", Secret: base64.StdEncoding.EncodeToString(alice.Secret)},
			{IDHex: hex.EncodeToString(bob.ID[:]), Label: "bob", Secret: base64.StdEncoding.EncodeToString(bob.Secret)},
			{IDHex: hex.EncodeToString(charlie.ID[:]), Label: "charlie", Secret: base64.StdEncoding.EncodeToString(charlie.Secret)},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(100 * time.Millisecond)

	// Place a 20 KB TSPU in front of server so Alice & Bob genuinely measure ~20KB and send REAL telemetry!
	cfg20K := StrictTSPUConfig()
	cfg20K.SaturationBytes = 20480
	cfg20K.CaptureBodiesForAudit = false
	tspu20K := NewTSPUSimulator(srvAddr, cfg20K)
	tspuLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = tspu20K.ServeTCP(ctx, tspuLn) }()

	fastProbe := &probe.Config{
		MinBytes:       4096,
		MaxBytes:       32768,
		Precision:      2048,
		SafetyMargin:   0.20,
		RetriesPerStep: 1,
		StallTimeout:   280 * time.Millisecond,
		MaxTrialTime:   5 * time.Second,
	}

	// Alice and Bob each connect, run real binary calibration, transfer >= 3 real HTTP exchanges,
	// and let wireSessionHooks AUTOMATICALLY emit genuine FrameASNReport (zero manual fake calls!).
	for _, u := range []*mcrypto.UserRecord{alice, bob} {
		c, err := proxy.NewClient(proxy.ClientConfig{
			CarrierMode:        "sub16k-http",
			ServerAddr:         tspuLn.Addr().String(),
			DecoyHost:          "cdn.example.org",
			AutoProbeThreshold: true,
			ClientASN:          testASN,
			Workers:            3,
			PSK:                idCfg.PSK,
			X25519Pub:          idCfg.X25519Pub,
			MLKEMPub:           idCfg.MLKEMPub,
			UserIDHex:          hex.EncodeToString(u.ID[:]),
			UserSecret:         base64.StdEncoding.EncodeToString(u.Secret),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.ProbeConfig = fastProbe
		s, cErr := c.Connect(ctx)
		if cErr != nil {
			t.Fatalf("user %s connect: %v", u.Label, cErr)
		}
		// Pump 32 KB echo -> guarantees >= 4 real HTTP carrier exchanges so real telemetry loop triggers!
		st, err := s.OpenStream(ctx, echoAddr)
		if err != nil {
			t.Fatalf("user %s OpenStream: %v", u.Label, err)
		}
		buf := bytes.Repeat([]byte("real-asn-telemetry-payload-"), 1200)
		go func() { _, _ = st.Write(buf); _ = st.CloseWrite() }()
		got, err := io.ReadAll(st)
		if err != nil || !bytes.Equal(got, buf) {
			t.Fatalf("user %s echo failed: err=%v len=%d", u.Label, err, len(got))
		}
		// Give wireSessionHooks ticker (120ms) time to push real FrameASNReport to server.
		time.Sleep(260 * time.Millisecond)
		// Send tiny ping stream so worker flushes queued FrameASNReport immediately.
		stFlush, _ := s.OpenStream(ctx, echoAddr)
		if stFlush != nil {
			_, _ = stFlush.Write([]byte("flush"))
			_ = stFlush.CloseWrite()
			_, _ = io.ReadAll(stFlush)
		}
		_ = s.Close()
	}

	// Verify real quorum formed on server ASNOracle with genuine RTT and measured ~20KB threshold!
	deadline := time.Now().Add(2 * time.Second)
	var recOK bool
	for time.Now().Before(deadline) {
		if _, ok := srv.ASNOracle.Recommend(testASN); ok {
			recOK = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !recOK {
		t.Fatalf("expected multi-user Alice+Bob real telemetry to establish ASNOracle quorum for AS%d", testASN)
	}

	// Charlie joins on AS8359 WITHOUT running calibration -> MUST auto-receive collective FrameMorphUpdate!
	charlieCli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode:      "sub16k-http",
		ServerAddr:       lnA.Addr().String(), // Connected via Relay-A (we'll also test manual migrate on Charlie!)
		DecoyHost:        "cdn.example.org",
		ClientASN:        testASN,
		AllowAutoMigrate: true,
		Workers:          2,
		PSK:              idCfg.PSK,
		X25519Pub:        idCfg.X25519Pub,
		MLKEMPub:         idCfg.MLKEMPub,
		UserIDHex:        hex.EncodeToString(charlie.ID[:]),
		UserSecret:       base64.StdEncoding.EncodeToString(charlie.Secret),
	}, nil)
	httpMigCh := make(chan sentinel.MigrateHint, 1)
	charlieCli.OnMigrate = func(h sentinel.MigrateHint) {
		select {
		case httpMigCh <- h:
		default:
		}
	}
	charlieSess, err := charlieCli.Connect(ctx)
	if err != nil {
		t.Fatalf("Charlie connect: %v", err)
	}
	defer charlieSess.Close()

	stC, err := charlieSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("Charlie OpenStream: %v", err)
	}
	defer stC.Close()
	// Wait briefly for worker to receive server-pushed FrameMorphUpdate.
	time.Sleep(200 * time.Millisecond)

	cPol := charlieSess.Policy()
	if !strings.HasPrefix(cPol.Name, "asn-collective-") || cPol.CarrierByteBudgetMax >= 20480 || cPol.CarrierByteBudgetMax < 8000 {
		t.Fatalf("expected Charlie to auto-receive collective ~20KB-derived budget via FrameMorphUpdate, got policy=%q budgetMax=%d",
			cPol.Name, cPol.CarrierByteBudgetMax)
	}
	t.Logf("[E2E 4 - Real Multi-User ASN Oracle] PASSED! Single-user spoof blocked; Alice+Bob real telemetry formed quorum -> Charlie got %q (budgetMax=%dB)",
		cPol.Name, cPol.CarrierByteBudgetMax)

	// --- Part B2: Operator Manual Migrate via Admin API POST /v1/migrate on REGULAR sub16k-http client (Charlie)! ---
	beforeBForHTTP := relayB.ConnectionsSeen.Load()
	migReq, _ := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/v1/migrate",
		bytes.NewReader([]byte(`{"backup_endpoints":["`+lnB.Addr().String()+`"],"backup_domains":["backup-cdn.example.org"]}`)))
	migReq.Header.Set("Authorization", "Bearer "+adminToken)
	migReq.Header.Set("Content-Type", "application/json")
	migResp, err := (&http.Client{Timeout: 4 * time.Second}).Do(migReq)
	if err != nil || migResp.StatusCode != 200 {
		t.Fatalf("POST /v1/migrate failed: err=%v resp=%v", err, migResp)
	}
	_ = migResp.Body.Close()

	select {
	case hint := <-httpMigCh:
		if hint.Reason != "operator_manual_migrate" {
			t.Fatalf("unexpected migrate reason: %q", hint.Reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Sub16K-HTTP client (Charlie) did not receive manual FrameMigrateHint from POST /v1/migrate")
	}

	// Send data on Charlie's EXISTING stream -> MUST now switch seamlessly to Relay-B!
	msgC := []byte("CHARLIE-SUB16K-HTTP-AFTER-MANUAL-ADMIN-MIGRATE")
	_, _ = stC.Write(msgC)
	_ = stC.CloseWrite()
	gotC, err := io.ReadAll(stC)
	if err != nil || !bytes.Equal(gotC, msgC) {
		t.Fatalf("Charlie post-migrate echo failed: err=%v got=%q", err, gotC)
	}
	afterBForHTTP := relayB.ConnectionsSeen.Load()
	if afterBForHTTP <= beforeBForHTTP {
		t.Fatalf("Sub16K-HTTP client did not migrate to Relay-B! before=%d after=%d", beforeBForHTTP, afterBForHTTP)
	}
	t.Logf("[E2E 5 - Manual Admin Migrate on HTTP/TLS Carrier] PASSED! Charlie (sub16k-http) migrated live Relay-A -> Relay-B (conns=%d -> %d)",
		beforeBForHTTP, afterBForHTTP)

	// --- Part B1: MultiPath client on Relay-A reacts to ProbeSentinel confirmed-replay alert -> switches to Relay-B! ---
	migratedCh := make(chan sentinel.MigrateHint, 1)
	mpCli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode:      "multipath",
		Relays:           []string{lnA.Addr().String()},
		DecoyHost:        "cdn.example.org",
		AllowAutoMigrate: true,
		Workers:          2,
		PSK:              idCfg.PSK,
		X25519Pub:        idCfg.X25519Pub,
		MLKEMPub:         idCfg.MLKEMPub,
		UserIDHex:        hex.EncodeToString(bob.ID[:]),
		UserSecret:       base64.StdEncoding.EncodeToString(bob.Secret),
	}, nil)
	mpCli.OnMigrate = func(h sentinel.MigrateHint) {
		select {
		case migratedCh <- h:
		default:
		}
	}
	mpSess, err := mpCli.Connect(ctx)
	if err != nil {
		t.Fatalf("MultiPath connect: %v", err)
	}
	defer mpSess.Close()

	stMP, err := mpSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer stMP.Close()

	now := time.Now()
	srv.Sentinel.RecordProbe("203.0.113.1:5000", sentinel.ProbeReplayAttack, now)
	srv.Sentinel.RecordProbe("203.0.113.2:5001", sentinel.ProbeReplayAttack, now.Add(time.Second))

	select {
	case hint := <-migratedCh:
		t.Logf("MultiPath client received ProbeSentinel FrameMigrateHint: %+v", hint)
	case <-time.After(3 * time.Second):
		t.Fatal("MultiPath client did not receive FrameMigrateHint via SetOnMigrateHint")
	}

	beforeB := relayB.ConnectionsSeen.Load()
	msg := []byte("TRAFFIC-AFTER-PROACTIVE-MIGRATION-TO-RELAY-B")
	_, _ = stMP.Write(msg)
	_ = stMP.CloseWrite()
	gotMP, err := io.ReadAll(stMP)
	if err != nil || !bytes.Equal(gotMP, msg) {
		t.Fatalf("post-migration echo failed: err=%v got=%q", err, gotMP)
	}
	afterB := relayB.ConnectionsSeen.Load()
	if afterB <= beforeB {
		t.Fatalf("MultiPath client did not actually migrate traffic to Relay-B! before=%d after=%d", beforeB, afterB)
	}
	t.Logf("[E2E 6 - ProbeSentinel MultiPath Migrate] PASSED! Live stream migrated seamlessly Relay-A -> Relay-B (conns=%d -> %d)", beforeB, afterB)
}
