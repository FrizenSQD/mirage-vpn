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

// TestMIRAGEVsBaselineAgainstFullTSPU proves end-to-end that:
//  1. A baseline long-lived TCP VPN dies on the 16KB Russian TSPU saturation threshold.
//  2. A baseline high-entropy encrypted flow (Shadowsocks-like) is reset by the entropy DPI filter.
//  3. A baseline WireGuard 148-byte handshake is dropped by the signature DPI filter.
//  4. TSPU Active Probing against MIRAGE sees an ordinary nginx web server (SilentMirror).
//  5. Full MIRAGE (PQ X25519+ML-KEM-768 + Keyed Entropy + Sub-16KB STSS + SOCKS5) transmits 128 KB
//     round-trip (256 KB total = 16x the 16KB limit!) right through the SAME TSPU with ZERO blocks!
//  6. When UDP is 100% blackholed by TSPU, MIRAGE AutoCircular evacuates seamlessly to Sub-16KB HTTP!
func TestMIRAGEVsBaselineAgainstFullTSPU(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Target destination behind the VPN (e.g. an external HTTPS/TCP service).
	echoAddr, err := startLocalTCPEcho(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// --- PART 1: Prove Baseline Protocols FAIL against our Strict TSPU Simulator ---
	baseTSPU := NewTSPUSimulator(echoAddr, StrictTSPUConfig())
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = baseTSPU.ServeTCP(ctx, baseLn) }()

	// 1A. Baseline long-lived TCP (like VLESS/Trojan/AnyTLS single socket) -> MUST stall at 16 KB!
	gotBaseline, baseErr := BaselineLongTCPTest(baseLn.Addr().String(), 64*1024)
	if baseErr == nil {
		t.Fatalf("expected baseline long TCP stream to die at 16KB saturation, but it transferred %dB", gotBaseline)
	}
	if baseTSPU.Stats().Saturation16KBDrops == 0 {
		t.Fatal("expected TSPU 16KB saturation drop counter > 0 for baseline TCP")
	}
	t.Logf("[BASELINE 1 - Long TCP]      BLOCKED by TSPU 16KB Saturation Drop (stalled after %d bytes)", gotBaseline)

	// 1B. Baseline raw high-entropy stream (like Shadowsocks) -> MUST be reset by entropy DPI!
	rawConn, err := net.DialTimeout("tcp", baseLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	highEnt := make([]byte, 512)
	_, _ = rand.Read(highEnt)
	_, _ = rawConn.Write(highEnt)
	_ = rawConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	_, _ = rawConn.Read(make([]byte, 64))
	_ = rawConn.Close()
	time.Sleep(30 * time.Millisecond)
	if baseTSPU.Stats().HighEntropyBlocks == 0 {
		t.Fatal("expected high-entropy Shadowsocks-like stream to be blocked by TSPU")
	}
	t.Logf("[BASELINE 2 - High-Entropy]  BLOCKED by TSPU High-Entropy DPI (blocks=%d)", baseTSPU.Stats().HighEntropyBlocks)

	// 1C. Baseline WireGuard 148-byte handshake -> MUST be blocked by signature DPI!
	wgConn, err := net.DialTimeout("tcp", baseLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	wgInit := make([]byte, 148)
	_, _ = rand.Read(wgInit)
	wgInit[0], wgInit[1], wgInit[2], wgInit[3] = 0x01, 0x00, 0x00, 0x00
	_, _ = wgConn.Write(wgInit)
	_ = wgConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, _ = wgConn.Read(make([]byte, 64))
	_ = wgConn.Close()
	time.Sleep(30 * time.Millisecond)
	if baseTSPU.Stats().SignatureBlocks == 0 {
		t.Fatal("expected WireGuard 148B signature to be blocked by TSPU")
	}
	t.Logf("[BASELINE 3 - WireGuard]     BLOCKED by TSPU Signature DPI (blocks=%d)", baseTSPU.Stats().SignatureBlocks)

	// --- PART 2: Launch real MIRAGE Server behind the SAME Strict TSPU Simulator ---
	id, err := mcrypto.GenerateServerIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idCfg := id.ExportConfig()

	// Pick free port for MIRAGE server HTTP carrier.
	tmpLn, _ := net.Listen("tcp", "127.0.0.1:0")
	mirageSrvAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	srv, err := proxy.NewServer(proxy.ServerConfig{
		Identity:     idCfg,
		HTTPListen:   mirageSrvAddr,
		PolicyPreset: "default",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	// Put Strict TSPU directly in front of MIRAGE server!
	mirageTSPU := NewTSPUSimulator(mirageSrvAddr, StrictTSPUConfig())
	tspuLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = mirageTSPU.ServeTCP(ctx, tspuLn) }()

	// 2A. Active Probing Test against MIRAGE server through TSPU.
	probeRes := RunActiveProbe(tspuLn.Addr().String())
	if probeRes.DetectedAsVPN {
		t.Fatalf("MIRAGE failed Active Probing resistance: %+v", probeRes)
	}
	t.Logf("[MIRAGE - Active Probing]    PASSED! Censor saw HTTP %d decoy web page (DetectedAsVPN=%v)",
		probeRes.PlainHTTPStatus, probeRes.DetectedAsVPN)

	// 2B. Launch MIRAGE Client pointing AT the TSPU middlebox + local SOCKS5 proxy!
	tmpProxyLn, _ := net.Listen("tcp", "127.0.0.1:0")
	localProxyAddr := tmpProxyLn.Addr().String()
	_ = tmpProxyLn.Close()

	cli, err := proxy.NewClient(proxy.ClientConfig{
		LocalProxy:  localProxyAddr,
		CarrierMode: "sub16k-http",
		ServerAddr:  tspuLn.Addr().String(), // Traffic flows THROUGH the Strict TSPU!
		DecoyHost:   "cdn.edge-metrics.net",
		Workers:     4,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = cli.Start(ctx) }()
	time.Sleep(150 * time.Millisecond)

	// Tunnel 128 KB round-trip (256 KB total — 16x larger than the 16KB TSPU saturation limit!) via SOCKS5!
	tunConn, err := proxy.DialSOCKS5(localProxyAddr, echoAddr)
	if err != nil {
		t.Fatalf("DialSOCKS5 through MIRAGE+TSPU failed: %v", err)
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
	if err != nil {
		t.Fatalf("ReadAll through MIRAGE+TSPU failed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("MIRAGE echo mismatch: got %dB, want %dB", len(echoed), len(payload))
	}

	mStats := mirageTSPU.Stats()
	if mStats.Saturation16KBDrops != 0 || mStats.HighEntropyBlocks != 0 || mStats.SignatureBlocks != 0 {
		t.Fatalf("MIRAGE triggered TSPU rules! stats=%+v", mStats)
	}
	if mStats.MaxBytesOnAnySocket >= 16384 {
		t.Fatalf("MIRAGE exceeded 16KB on a TCP socket: %dB", mStats.MaxBytesOnAnySocket)
	}
	t.Logf("[MIRAGE - Full Strict TSPU]  PASSED 100%%! 128KB echoed (256KB app data) across %d ephemeral sockets | max/sock=%dB (<16384!) | 16KB drops=%d | entropy blocks=%d | sig blocks=%d",
		mStats.TotalTCPConnections, mStats.MaxBytesOnAnySocket, mStats.Saturation16KBDrops, mStats.HighEntropyBlocks, mStats.SignatureBlocks)

	// --- PART 3: Prove AutoCircular UDP Blackhole -> TCP Sub-16KB Evacuation ---
	udpDropCfg := StrictTSPUConfig()
	udpDropCfg.EnableUDPBlackhole = true
	udpTSPU := NewTSPUSimulator(mirageSrvAddr, udpDropCfg)
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = udpTSPU.ServeUDPBlackhole(ctx, udpLn) }()

	evacClient, err := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "udp-cps",
		ServerAddr:  udpLn.LocalAddr().String(), // 100% UDP blackhole!
		FallbackTCP: tspuLn.Addr().String(),     // Evacuate through Strict TCP TSPU!
		DecoyHost:   "cdn.edge-metrics.net",
		Workers:     2,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	evacSess, err := evacClient.Connect(ctx)
	if err != nil {
		t.Fatalf("expected AutoCircular UDP->TCP evacuation to succeed, got: %v", err)
	}
	defer evacSess.Close()

	st, err := evacSess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("OpenStream after UDP evacuation failed: %v", err)
	}
	checkMsg := []byte("SURVIVED-UDP-BLACKHOLE-AND-16KB-TSPU!")
	go func() { _, _ = st.Write(checkMsg); _ = st.CloseWrite() }()
	gotEvac, _ := io.ReadAll(st)
	if !bytes.Equal(gotEvac, checkMsg) {
		t.Fatalf("evacuation echo mismatch: got %q", gotEvac)
	}
	t.Logf("[MIRAGE - UDP Blackhole]     PASSED! Dropped %d UDP packets -> AutoCircular evacuated to Sub-16KB HTTP seamlessly!",
		udpTSPU.Stats().UDPPacketsDropped)
}
