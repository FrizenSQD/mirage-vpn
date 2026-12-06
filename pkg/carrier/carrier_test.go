package carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

func startEchoSessionHandler(ctx context.Context) func(s *session.Session) {
	return func(s *session.Session) {
		for {
			st, err := s.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func(stream *session.Stream) {
				defer stream.Close()
				_, _ = io.Copy(stream, stream)
			}(st)
		}
	}
}

func TestSub16KHTTPCarrierAndSilentMirrorActiveProbing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	pol := shaper.DefaultAntiTSPU()
	pol.JitterMinMs, pol.JitterMaxMs = 0, 0
	store := NewSessionStore(id, pol, startEchoSessionHandler(ctx))
	defer store.CloseAll()

	srv := NewSub16KHTTPServer(store, "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx, ln) }()

	// 1. Active Probing Test: standard HTTP browser request MUST receive authentic decoy HTML (SilentMirror).
	resp, err := http.Get("http://" + ln.Addr().String() + "/index.html")
	if err != nil {
		t.Fatalf("active probe failed: %v", err)
	}
	decoyBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(decoyBody), "Edge Static Portal") {
		t.Fatalf("SilentMirror failed on active probe: status=%d body=%q", resp.StatusCode, decoyBody)
	}

	// 2. Active Probing Test with forged Cookie -> MUST still hit SilentMirror!
	req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+"/api/v2/telemetry/events", strings.NewReader("probe"))
	req.Header.Set("Cookie", "_ga=invalidtoken; _gid=invalidgid")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("forged cookie probe failed: %v", err)
	}
	decoyBody2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if !strings.Contains(string(decoyBody2), "Edge Static Portal") {
		t.Fatalf("SilentMirror leaked on forged cookie: %q", decoyBody2)
	}
	if srv.ActiveProbesBlocked.Load() < 2 {
		t.Fatalf("expected >=2 active probes silently mirrored, got %d", srv.ActiveProbesBlocked.Load())
	}

	// 3. Real MIRAGE transfer: 64 KB echoed over Sub-16KB HTTP carriers!
	cli := NewSub16KHTTPClient(ln.Addr().String(), "cdn.example.org", id.PublicBundle(), desync.NewAutoCircular(nil, nil))
	sess, err := cli.Handshake(ctx)
	if err != nil {
		t.Fatalf("Handshake failed: %v", err)
	}
	defer sess.Close()
	go cli.Run(ctx, sess, 4)

	st, err := sess.OpenStream(ctx, "echo.local:80")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)
	go func() {
		_, _ = st.Write(payload)
		_ = st.CloseWrite()
	}()
	echoed, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(echoed), len(payload))
	}
	if maxSock := cli.MaxBytesPerSocket.Load(); maxSock >= 16384 {
		t.Fatalf("VIOLATION: a TCP carrier socket exceeded 16KB threshold: %d bytes!", maxSock)
	}
	t.Logf("Sub-16KB HTTP echoed 64KB cleanly across %d ephemeral TCP sockets (max bytes/socket = %d < 16384!)",
		cli.CarriersOpened.Load(), cli.MaxBytesPerSocket.Load())
}

func TestTLSMimicUDPCPSAndAsymSplitCarriers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	pol := shaper.DefaultAntiTSPU()
	pol.JitterMinMs, pol.JitterMaxMs = 0, 0
	store := NewSessionStore(id, pol, startEchoSessionHandler(ctx))
	defer store.CloseAll()

	// A. TLS-Mimic Carrier (TLS 1.3 + Sub-16KB)
	cert, err := GenerateSelfSignedCert("cdn.edge-metrics.net")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsSrv := NewTLSMimicServer(store, "", cert)
	go func() { _ = tlsSrv.Serve(ctx, tlsLn) }()

	tlsCli := NewTLSMimicClient(tlsLn.Addr().String(), "cdn.edge-metrics.net", true, id.PublicBundle(), nil)
	tlsSess, err := tlsCli.Handshake(ctx)
	if err != nil {
		t.Fatalf("TLS-Mimic handshake: %v", err)
	}
	go tlsCli.Run(ctx, tlsSess, 3)

	st1, err := tlsSess.OpenStream(ctx, "tls.test:443")
	if err != nil {
		t.Fatalf("TLS OpenStream: %v", err)
	}
	msg1 := bytes.Repeat([]byte("MIRAGE-TLS13-SUB16K-"), 1200) // ~24KB
	go func() { _, _ = st1.Write(msg1); _ = st1.CloseWrite() }()
	got1, _ := io.ReadAll(st1)
	if !bytes.Equal(got1, msg1) {
		t.Fatalf("TLS-Mimic echo mismatch")
	}
	_ = tlsSess.Close()
	t.Logf("TLS-Mimic echoed %dB across %d TLS 1.3 sockets (max/sock=%dB)", len(msg1), tlsCli.CarriersOpened.Load(), tlsCli.MaxBytesPerSocket.Load())

	// B. UDP-CPS Carrier (AmneziaWG 2.0-style I1-I3 + dynamic headers + silent drop)
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	udpSrv := NewUDPCPSServer(store)
	go func() { _ = udpSrv.Serve(ctx, udpConn) }()

	udpCli := NewUDPCPSClient(udpConn.LocalAddr().String(), "www.cloudflare.com", id.PublicBundle())
	udpSess, cliUDPConn, err := udpCli.HandshakeAndRun(ctx)
	if err != nil {
		t.Fatalf("UDP-CPS handshake: %v", err)
	}
	defer cliUDPConn.Close()
	st2, err := udpSess.OpenStream(ctx, "udp.test:53")
	if err != nil {
		t.Fatalf("UDP OpenStream: %v", err)
	}
	msg2 := bytes.Repeat([]byte("MIRAGE-UDP-CPS-AWG2-"), 600) // ~12KB
	go func() { _, _ = st2.Write(msg2); _ = st2.CloseWrite() }()
	got2, _ := io.ReadAll(st2)
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("UDP-CPS echo mismatch")
	}
	_ = udpSess.Close()
	if udpSrv.SilentDropsCount.Load() < 3 {
		t.Fatalf("expected >=3 CPS I1-I3 decoy packets silently absorbed, got %d", udpSrv.SilentDropsCount.Load())
	}
	t.Logf("UDP-CPS echoed %dB after %d CPS decoys silently absorbed", len(msg2), udpSrv.SilentDropsCount.Load())

	// C. Asymmetric Split Carrier (XHTTP-style separate Uplink & Downlink endpoints!)
	lnUp, _ := net.Listen("tcp", "127.0.0.1:0")
	lnDown, _ := net.Listen("tcp", "127.0.0.1:0")
	srvUp := NewSub16KHTTPServer(store, "")
	srvDown := NewSub16KHTTPServer(store, "")
	go func() { _ = srvUp.Serve(ctx, lnUp) }()
	go func() { _ = srvDown.Serve(ctx, lnDown) }()

	asymCli := NewAsymSplitClient(lnUp.Addr().String(), lnDown.Addr().String(), "asym.cdn.net", id.PublicBundle(), nil)
	asymSess, err := asymCli.Handshake(ctx)
	if err != nil {
		t.Fatalf("AsymSplit handshake: %v", err)
	}
	go asymCli.Run(ctx, asymSess, 2, 2)

	st3, err := asymSess.OpenStream(ctx, "asym.test:443")
	if err != nil {
		t.Fatalf("AsymSplit OpenStream: %v", err)
	}
	msg3 := bytes.Repeat([]byte("MIRAGE-ASYM-XHTTP-"), 1500) // ~27KB
	go func() { _, _ = st3.Write(msg3); _ = st3.CloseWrite() }()
	got3, _ := io.ReadAll(st3)
	if !bytes.Equal(got3, msg3) {
		t.Fatalf("AsymSplit echo mismatch")
	}
	_ = asymSess.Close()
	t.Logf("AsymSplit echoed %dB cleanly (Uplink sockets=%d on %s, Downlink sockets=%d on %s)",
		len(msg3), asymCli.Uplink.CarriersOpened.Load(), lnUp.Addr(), asymCli.Downlink.CarriersOpened.Load(), lnDown.Addr())
}
