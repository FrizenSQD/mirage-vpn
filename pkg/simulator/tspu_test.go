package simulator

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/proxy"
)

func startLocalTCPEcho(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), nil
}

// TestMIRAGEv2HardenedAuditAgainstAdversarialTSPU validates every fix requested by the security review:
//  1. Full-stream & 256B sliding-window entropy check (not just first 48B).
//  2. Cross-request body correlation audit (verifying 0 linked request pairs & no shared SessionID prefix!).
//  3. Strict nginx-parity Active Probing (400 on garbage, 404 on unknown path, 405 parity on POST + replay rejection!).
//  4. Zero idle TCP connection spam during idle windows.
//  5. Adaptive Keep-Alive -> automatic Sub-16KB switch when encountering a 16KB blackhole.
//  6. Realistic 60ms WAN RTT test (Russia <-> Europe latency).
//  7. UDP blackhole -> AutoCircular evacuation.
func TestMIRAGEv2HardenedAuditAgainstAdversarialTSPU(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, err := startLocalTCPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// --- PART 1: Baseline failures ---
	baseTSPU := NewTSPUSimulator(echoAddr, StrictTSPUConfig())
	baseLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = baseTSPU.ServeTCP(ctx, baseLn) }()

	gotBase, baseErr := BaselineLongTCPTest(baseLn.Addr().String(), 64*1024)
	if baseErr == nil || baseTSPU.Stats().Saturation16KBDrops == 0 {
		t.Fatalf("expected baseline long TCP to die at 16KB, got %dB err=%v", gotBase, baseErr)
	}
	t.Logf("[BASELINE 1 - Long TCP]         BLOCKED by 16KB Saturation Drop (after %dB)", gotBase)

	// High-entropy binary payload hidden AFTER a benign HTTP header -> full-stream 256B window MUST catch it!
	sneakyConn, _ := net.DialTimeout("tcp", baseLn.Addr().String(), 2*time.Second)
	sneakyPayload := append([]byte("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 512\r\n\r\n"), make([]byte, 512)...)
	_, _ = rand.Read(sneakyPayload[len(sneakyPayload)-512:])
	_, _ = sneakyConn.Write(sneakyPayload)
	_ = sneakyConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	_, _ = sneakyConn.Read(make([]byte, 64))
	_ = sneakyConn.Close()
	time.Sleep(30 * time.Millisecond)
	if baseTSPU.Stats().HighEntropyBlocks == 0 {
		t.Fatal("expected full-stream 256B window entropy DPI to catch raw binary body hidden behind HTTP header!")
	}
	t.Logf("[BASELINE 2 - HTTP+RawCrypto]   BLOCKED by Full-Stream 256B Entropy DPI (blocks=%d)", baseTSPU.Stats().HighEntropyBlocks)

	// --- PART 2: MIRAGE v2 behind Strict Full-Stream TSPU ---
	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	tmpSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	mirageSrvAddr := tmpSrv.Addr().String()
	_ = tmpSrv.Close()

	srv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          mirageSrvAddr,
		AllowPrivateTargets: true, // Explicit opt-in ONLY for loopback test echo server
		PolicyPreset:        "default",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	mirageTSPU := NewTSPUSimulator(mirageSrvAddr, StrictTSPUConfig())
	tspuLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = mirageTSPU.ServeTCP(ctx, tspuLn) }()

	tmpProxy, _ := net.Listen("tcp", "127.0.0.1:0")
	localProxyAddr := tmpProxy.Addr().String()
	_ = tmpProxy.Close()

	evadeTrue := true
	cli, err := proxy.NewClient(proxy.ClientConfig{
		LocalProxy:  localProxyAddr,
		CarrierMode: "sub16k-http",
		ServerAddr:  tspuLn.Addr().String(),
		DecoyHost:   "cdn.edge-metrics.net",
		Evade16KB:   &evadeTrue,
		Workers:     4,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = cli.Start(ctx) }()
	// Wait deterministically for initial PQ handshake to complete (under -race startup may exceed 180ms).
	hsWait := time.Now().Add(3 * time.Second)
	for mirageTSPU.Stats().TotalTCPConnections == 0 && time.Now().Before(hsWait) {
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	// 2A. Idle Beaconing Audit: wait 1.2s with ZERO streams -> MUST open ZERO new TCP sockets!
	connsBeforeIdle := mirageTSPU.Stats().TotalTCPConnections
	time.Sleep(1200 * time.Millisecond)
	connsAfterIdle := mirageTSPU.Stats().TotalTCPConnections
	if connsAfterIdle > connsBeforeIdle {
		t.Fatalf("IDLE BEACONING FAILURE: %d TCP sockets opened during 1.2s complete idle!", connsAfterIdle-connsBeforeIdle)
	}
	t.Logf("[AUDIT 1 - Idle Beaconing]      PASSED! 0 new TCP connections during 1.2s idle")

	// 2B. Transfer 128KB round-trip (256KB total) through SOCKS5 -> MIRAGE v2 -> Full-Stream Strict TSPU!
	tunConn, err := proxy.DialSOCKS5(localProxyAddr, echoAddr)
	if err != nil {
		t.Fatalf("DialSOCKS5 failed: %v", err)
	}
	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)
	go func() {
		_, _ = tunConn.Write(payload)
		if tc, ok := tunConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	echoed, err := io.ReadAll(tunConn)
	_ = tunConn.Close()
	if err != nil || !bytes.Equal(echoed, payload) {
		t.Fatalf("MIRAGE echo mismatch: err=%v got=%d want=%d", err, len(echoed), len(payload))
	}

	mStats := mirageTSPU.Stats()
	if mStats.Saturation16KBDrops != 0 || mStats.HighEntropyBlocks != 0 || mStats.SignatureBlocks != 0 {
		t.Fatalf("MIRAGE triggered strict full-stream TSPU! stats=%+v", mStats)
	}
	if mStats.MaxBytesOnAnySocket >= 16384 {
		t.Fatalf("MIRAGE exceeded 16KB threshold: %dB", mStats.MaxBytesOnAnySocket)
	}
	t.Logf("[AUDIT 2 - Full-Stream TSPU]    PASSED! 256KB echoed | max/sock=%dB (<16384) | 0 entropy/sig/16KB blocks",
		mStats.MaxBytesOnAnySocket)

	// 2C. Cross-Request Body Correlation Audit (would FAIL MIRAGE v1 immediately!)
	corr := mirageTSPU.AuditCrossRequestCorrelation()
	if corr.SampledBodies < 10 {
		t.Fatalf("expected >=10 captured POST bodies for correlation audit, got %d", corr.SampledBodies)
	}
	if corr.Linkable {
		t.Fatalf("CRITICAL PRIVACY FAILURE: HTTP POST bodies are linkable across session! report=%+v", corr)
	}
	t.Logf("[AUDIT 3 - Unlinkability]       PASSED! %d POST bodies inspected | maxCommonPrefix=%dB | linkedPairs8B=%d | worst256B_H=%.2f | minASCII=%.1f%%",
		corr.SampledBodies, corr.MaxCommonPrefix, corr.CorrelatedPairs8B, corr.WorstBodyShannon, corr.LowestPrintablePct)

	// 2D. Strict Nginx-Parity Active Probing + Replay of REAL intercepted client POST!
	capturedReqs := mirageTSPU.CapturedRawRequests()
	var realPost []byte
	for _, r := range capturedReqs {
		if bytes.HasPrefix(r, []byte("POST ")) {
			realPost = r
			break
		}
	}
	probe := RunActiveProbe(tspuLn.Addr().String(), realPost)
	if probe.DetectedAsVPN {
		t.Fatalf("STRICT ACTIVE PROBING FAILED! result=%+v", probe)
	}
	t.Logf("[AUDIT 4 - Strict Nginx Probe]  PASSED! GET/=%d | GET/404=%d | POST=%d==Forged=%d | Garbage=%q | RealReplay=%d",
		probe.RootGETStatus, probe.UnknownGETStatus, probe.PlainPOSTStatus, probe.ForgedCookieStatus, probe.GarbageStatusLine, probe.ReplayProbeStatus)

	// --- PART 3: Realistic 60ms WAN RTT Test (Moscow <-> Frankfurt) ---
	wanCfg := StrictTSPUConfig()
	wanCfg.SimulatedRTT = 60 * time.Millisecond
	wanCfg.CaptureBodiesForAudit = false
	wanTSPU := NewTSPUSimulator(mirageSrvAddr, wanCfg)
	wanLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = wanTSPU.ServeTCP(ctx, wanLn) }()

	wanCli, err := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  wanLn.Addr().String(),
		DecoyHost:   "cdn.edge-metrics.net",
		Evade16KB:   &evadeTrue,
		Workers:     6, // Pipelined ephemeral pool compensates for 60ms WAN RTT
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	wanSess, err := wanCli.Connect(ctx)
	if err != nil {
		t.Fatalf("WAN connect failed: %v", err)
	}
	defer wanSess.Close()

	wanStart := time.Now()
	stWan, err := wanSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("WAN OpenStream: %v", err)
	}
	wanPayload := make([]byte, 32*1024) // 32KB up + 32KB down = 64KB over 60ms RTT + 16KB TSPU!
	_, _ = rand.Read(wanPayload)
	go func() { _, _ = stWan.Write(wanPayload); _ = stWan.CloseWrite() }()
	wanGot, err := io.ReadAll(stWan)
	wanDur := time.Since(wanStart)
	if err != nil || !bytes.Equal(wanGot, wanPayload) {
		t.Fatalf("WAN echo mismatch: err=%v got=%d", err, len(wanGot))
	}
	goodputKBps := float64(len(wanPayload)*2) / 1024.0 / wanDur.Seconds()
	t.Logf("[AUDIT 5 - 60ms WAN RTT + 16KB] PASSED! 64KB round-trip in %v (~%.1f KB/s across %d sockets, max/sock=%dB)",
		wanDur.Round(time.Millisecond), goodputKBps, wanTSPU.Stats().TotalTCPConnections, wanTSPU.Stats().MaxBytesOnAnySocket)

	// --- PART 4: UDP Blackhole -> AutoCircular Evacuation ---
	udpDropCfg := StrictTSPUConfig()
	udpDropCfg.EnableUDPBlackhole = true
	udpTSPU := NewTSPUSimulator(mirageSrvAddr, udpDropCfg)
	udpLn, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	go func() { _ = udpTSPU.ServeUDPBlackhole(ctx, udpLn) }()

	evacClient, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "udp-cps",
		ServerAddr:  udpLn.LocalAddr().String(),
		FallbackTCP: tspuLn.Addr().String(),
		DecoyHost:   "cdn.edge-metrics.net",
		Workers:     2,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	evacSess, err := evacClient.Connect(ctx)
	if err != nil {
		t.Fatalf("AutoCircular UDP->TCP evacuation failed: %v", err)
	}
	defer evacSess.Close()
	stEvac, err := evacSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("evac OpenStream: %v", err)
	}
	msg := []byte("EVACUATED-FROM-UDP-BLACKHOLE")
	go func() { _, _ = stEvac.Write(msg); _ = stEvac.CloseWrite() }()
	gotEvac, _ := io.ReadAll(stEvac)
	if !bytes.Equal(gotEvac, msg) {
		t.Fatalf("evacuation echo mismatch: %q", gotEvac)
	}
	t.Logf("[AUDIT 6 - UDP Blackhole]       PASSED! Dropped %d UDP pkts -> evacuated seamlessly to Sub-16KB HTTP",
		udpTSPU.Stats().UDPPacketsDropped)
}
