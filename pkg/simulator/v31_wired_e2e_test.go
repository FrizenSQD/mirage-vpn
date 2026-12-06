package simulator

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/proxy"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
)

// TestMultiUserRevocationEndToEndEnforcedOnServer proves the critical security fix end-to-end:
//  1. When server has Users configured, a client with only the shared group PSK is STRICTLY REJECTED.
//  2. Alice and Bob authenticate with their personal 40-byte tokens and transfer real traffic.
//  3. Revoking Alice IMMEDIATELY kills her active session and blocks new handshakes, while Bob continues uninterrupted!
func TestMultiUserRevocationEndToEndEnforcedOnServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, err := startLocalTCPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	reg := mcrypto.NewUserRegistry()
	alice, _ := reg.AddUser("alice")
	bob, _ := reg.AddUser("bob")

	tmpSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	srvAddr := tmpSrv.Addr().String()
	_ = tmpSrv.Close()

	srv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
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
	time.Sleep(80 * time.Millisecond)

	// 1. Rogue client using ONLY shared group PSK (no personal user creds) MUST be strictly rejected!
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

	// 2. Alice and Bob connect with their personal 40B credentials.
	aliceCli, err := proxy.NewClient(proxy.ClientConfig{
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
	if err != nil {
		t.Fatal(err)
	}
	aliceSess, err := aliceCli.Connect(ctx)
	if err != nil {
		t.Fatalf("Alice personal auth failed: %v", err)
	}
	defer aliceSess.Close()

	bobCli, err := proxy.NewClient(proxy.ClientConfig{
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
	if err != nil {
		t.Fatal(err)
	}
	bobSess, err := bobCli.Connect(ctx)
	if err != nil {
		t.Fatalf("Bob personal auth failed: %v", err)
	}
	defer bobSess.Close()

	// Verify Alice works before revocation.
	stA, err := aliceSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("Alice OpenStream before revoke: %v", err)
	}
	go func() { _, _ = stA.Write([]byte("hello-alice")); _ = stA.CloseWrite() }()
	gotA, _ := io.ReadAll(stA)
	if string(gotA) != "hello-alice" {
		t.Fatalf("Alice echo mismatch: %q", gotA)
	}

	// 3. Revoke Alice -> active session killed immediately & new handshake rejected!
	killed := srv.Store.RevokeUser(alice.ID)
	if killed != 1 {
		t.Fatalf("expected 1 active Alice session killed upon revocation, got %d", killed)
	}
	if _, err := aliceCli.Connect(ctx); err == nil {
		t.Fatal("SECURITY HOLE: revoked user Alice was able to reconnect!")
	}

	// 4. Bob MUST still work cleanly after Alice's revocation!
	stB, err := bobSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("Bob OpenStream after Alice revoke failed: %v", err)
	}
	go func() { _, _ = stB.Write([]byte("hello-bob-still-active")); _ = stB.CloseWrite() }()
	gotB, _ := io.ReadAll(stB)
	if string(gotB) != "hello-bob-still-active" {
		t.Fatalf("Bob echo mismatch: %q", gotB)
	}
	t.Logf("[E2E 1 - Multi-User Revocation] PASSED! Group PSK blocked; Alice revoked (killed=%d, reconnect blocked); Bob unaffected", killed)
}

// TestLiveBinaryThresholdCalibrationAgainstRealServer proves AutoProbeThreshold runs live over the wire
// against a REAL MIRAGE server behind a non-standard 24KB ISP blackhole (no hardcoded 16KB assumption!).
func TestLiveBinaryThresholdCalibrationAgainstRealServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, err := startLocalTCPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	tmpSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	srvAddr := tmpSrv.Addr().String()
	_ = tmpSrv.Close()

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

	// Place a TSPU with a NON-STANDARD 24 KB (24,576 B) blackhole in front of the real server!
	cfg24K := StrictTSPUConfig()
	cfg24K.SaturationBytes = 24576
	cfg24K.CaptureBodiesForAudit = false
	tspu24K := NewTSPUSimulator(srvAddr, cfg24K)
	tspuLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = tspu24K.ServeTCP(ctx, tspuLn) }()

	// Client starts with AutoProbeThreshold=true -> discovers ~24KB live, sets budget ~20% below (~18KB), and tunnels 64KB!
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
	sess, err := cli.Connect(ctx)
	if err != nil {
		t.Fatalf("Calibrating Connect failed: %v", err)
	}
	defer sess.Close()

	pr := cli.LastProbe
	if !pr.HasDownlinkLimit || pr.SafeDownlinkBudget < 15000 || pr.SafeDownlinkBudget >= 24576 {
		t.Fatalf("expected live binary search to discover ~24KB limit (-> safe 15-21KB), got %+v", pr)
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
	t.Logf("[E2E 2 - Live Binary Probe]     PASSED! Discovered %s -> echoed 64KB with 0 post-calibration blackhole drops!", pr.Summary())
}

// TestCollectiveASNOracleAndProbeSentinelMigrationEndToEnd proves BOTH:
//  A. Two clients on AS8359 report a discovered 20KB threshold via FrameASNReport -> a brand-new 3rd client
//     joining on AS8359 AUTOMATICALLY receives the collective FrameMorphUpdate (~16KB budget)!
//  B. A MultiPath client with AllowAutoMigrate=true receives a confirmed-replay FrameMigrateHint via SetOnMigrateHint
//     and ACTUALLY migrates its traffic onto the backup relay!
func TestCollectiveASNOracleAndProbeSentinelMigrationEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, err := startLocalTCPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	tmpSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	srvAddr := tmpSrv.Addr().String()
	_ = tmpSrv.Close()

	// Start Relay-A (initial) and Relay-B (backup announced by ProbeSentinel).
	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	relayA := carrier.NewBlindRelay(srvAddr)
	go func() { _ = relayA.Serve(ctx, lnA) }()

	lnB, _ := net.Listen("tcp", "127.0.0.1:0")
	relayB := carrier.NewBlindRelay(srvAddr)
	go func() { _ = relayB.Serve(ctx, lnB) }()

	srv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
		BackupEndpoints:     []string{lnB.Addr().String()},
		BackupDomains:       []string{"backup-cdn.example.org"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	// Part A: Clients 1 & 2 (distinct sessions -> quorum=2) connect on AS8359 and send FrameASNReport with 10,000B limit.
	const testASN uint32 = 8359
	for i := 0; i < 2; i++ {
		c, _ := proxy.NewClient(proxy.ClientConfig{
			CarrierMode: "sub16k-http",
			ServerAddr:  srvAddr,
			DecoyHost:   "cdn.example.org",
			ClientASN:   testASN,
			Workers:     2,
			PSK:         idCfg.PSK,
			X25519Pub:   idCfg.X25519Pub,
			MLKEMPub:    idCfg.MLKEMPub,
		}, nil)
		s, cErr := c.Connect(ctx)
		if cErr != nil {
			t.Fatalf("client %d connect: %v", i, cErr)
		}
		// Send explicit measured threshold of 10,000B -> safe collective max = 8,000B!
		_ = s.SendASNReport([]byte(`{"asn":8359,"strategy_name":"sub10k","carrier_mode":"sub16k-http","measured_down_limit":10000,"success":true,"rtt_ms":45}`))
		time.Sleep(80 * time.Millisecond)
		_ = s.Close()
	}

	// Now a brand-new 3rd client joins on AS8359 -> MUST automatically receive FrameMorphUpdate with CarrierByteBudgetMax == 8000!
	c3, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		ClientASN:   testASN,
		Workers:     2,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	s3, err := c3.Connect(ctx)
	if err != nil {
		t.Fatalf("client 3 connect: %v", err)
	}
	defer s3.Close()
	// Open a stream briefly so worker pulls server-pushed FrameMorphUpdate!
	st3, err := s3.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("client 3 OpenStream: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	_ = st3.Close()

	if gotMax := s3.Policy().CarrierByteBudgetMax; gotMax != 8000 {
		t.Fatalf("expected new AS%d client to auto-receive collective budget 8000 via FrameMorphUpdate, got %d (policy=%q)",
			testASN, gotMax, s3.Policy().Name)
	}
	t.Logf("[E2E 3 - Collective ASN Oracle] PASSED! New AS%d client auto-received collective policy %q (budgetMax=%dB)",
		testASN, s3.Policy().Name, s3.Policy().CarrierByteBudgetMax)

	// Part B: MultiPath client on Relay-A with AllowAutoMigrate=true reacts to ProbeSentinel MigrateHint -> switches to Relay-B!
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

	// Trigger 2 confirmed in-path replay attacks -> ProbeSentinel broadcasts FrameMigrateHint([Relay-B])!
	now := time.Now()
	srv.Sentinel.RecordProbe("203.0.113.1:5000", sentinel.ProbeReplayAttack, now)
	srv.Sentinel.RecordProbe("203.0.113.2:5001", sentinel.ProbeReplayAttack, now.Add(time.Second))

	select {
	case hint := <-migratedCh:
		t.Logf("Client received FrameMigrateHint: %+v", hint)
	case <-time.After(3 * time.Second):
		t.Fatal("MultiPath client did not receive FrameMigrateHint via SetOnMigrateHint")
	}

	// Send new data on the SAME existing stream -> MUST now flow through Relay-B!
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
		t.Fatalf("client did not actually migrate traffic to Relay-B! Relay-B conns before=%d after=%d", beforeB, afterB)
	}
	t.Logf("[E2E 4 - ProbeSentinel Migrate] PASSED! Live stream migrated seamlessly from Relay-A to Relay-B (Relay-B conns=%d)", afterB)
}
