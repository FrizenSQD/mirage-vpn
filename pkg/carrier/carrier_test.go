package carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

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

// containsTLSGREASE scans a raw TLS ClientHello record for RFC 8701 GREASE values (0x?a?a).
// Go stdlib crypto/tls does NOT emit GREASE, whereas authentic Chrome uTLS (HelloChrome_Auto) DOES!
func containsTLSGREASE(clientHello []byte) bool {
	if len(clientHello) < 40 || clientHello[0] != 0x16 {
		return false
	}
	for i := 5; i+1 < len(clientHello); i++ {
		val := binary.BigEndian.Uint16(clientHello[i : i+2])
		hi := byte(val >> 8)
		lo := byte(val & 0xFF)
		if hi == lo && (hi&0x0F) == 0x0A {
			return true
		}
	}
	return false
}

func TestSilentMirrorStrictNginxParityAndZeroIdleSpam(t *testing.T) {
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

	addr := ln.Addr().String()

	// 1. GET / -> 200 OK nginx welcome page.
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body1, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body1), "Welcome to nginx!") {
		t.Fatalf("expected 200 nginx welcome, got %d %q", resp.StatusCode, body1)
	}

	// 2. GET /nonexistent-probe -> 404 Not Found (real nginx behavior).
	resp404, err := http.Get("http://" + addr + "/nonexistent-probe-999")
	if err != nil {
		t.Fatalf("GET 404: %v", err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != 404 {
		t.Fatalf("expected 404 Not Found on unknown path, got %d", resp404.StatusCode)
	}

	// 3. POST with forged Cookie MUST return IDENTICAL status (405 Not Allowed) as POST without Cookie!
	reqPlain, _ := http.NewRequest("POST", "http://"+addr+"/api/v2/telemetry/events", strings.NewReader("probe"))
	rPlain, _ := http.DefaultClient.Do(reqPlain)
	_ = rPlain.Body.Close()

	reqForged, _ := http.NewRequest("POST", "http://"+addr+"/api/v2/telemetry/events", strings.NewReader("probe"))
	reqForged.Header.Set("Cookie", "_ga=invalidtoken; _gid=invalidgid")
	rForged, _ := http.DefaultClient.Do(reqForged)
	_ = rForged.Body.Close()
	if rPlain.StatusCode != 405 || rForged.StatusCode != 405 {
		t.Fatalf("expected 405 Not Allowed parity for POST probes, got plain=%d forged=%d", rPlain.StatusCode, rForged.StatusCode)
	}

	// 4. Raw binary garbage MUST return 400 Bad Request (NOT 200 OK!).
	rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawConn.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03, '\r', '\n', '\r', '\n'})
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	rawResp, _ := io.ReadAll(rawConn)
	_ = rawConn.Close()
	if !strings.HasPrefix(string(rawResp), "HTTP/1.1 400 Bad Request") {
		t.Fatalf("CRITICAL: raw garbage probe did NOT receive 400 Bad Request! Got: %q", string(rawResp))
	}

	// 5. Zero Idle Spam test: handshake and stay idle for 1.2s with zero open streams -> MUST open 0 new TCP sockets!
	cli := NewSub16KHTTPClient(addr, "cdn.example.org", id.PublicBundle(), desync.NewAutoCircular(nil, nil))
	sess, err := cli.Handshake(ctx)
	if err != nil {
		t.Fatalf("Handshake failed: %v", err)
	}
	defer sess.Close()
	go cli.Run(ctx, sess, 4)

	afterHS := cli.CarriersOpened.Load()
	time.Sleep(1200 * time.Millisecond)
	afterIdle := cli.CarriersOpened.Load()
	if afterIdle-afterHS > 0 {
		t.Fatalf("IDLE SPAM DETECTED: opened %d new TCP sockets during 1.2s complete idle!", afterIdle-afterHS)
	}
	t.Logf("Zero idle spam verified: 0 TCP connections opened during 1.2s idle (total=%d)", afterIdle)

	// 6. Active transfer wakes instantly and stays < 16KB per socket.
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
	if err != nil || !bytes.Equal(echoed, payload) {
		t.Fatalf("echo mismatch: err=%v got=%d want=%d", err, len(echoed), len(payload))
	}
	if maxSock := cli.MaxBytesPerSocket.Load(); maxSock >= 16384 {
		t.Fatalf("VIOLATION: TCP socket exceeded 16KB threshold: %dB", maxSock)
	}
	t.Logf("Sub-16KB HTTP echoed 64KB cleanly across %d sockets (max/sock=%dB < 16384)", cli.CarriersOpened.Load(), cli.MaxBytesPerSocket.Load())

	// 7. WAN Keep-Alive mode (Evade16KB=false): verify drastically fewer TCP sockets when 16KB evasion isn't forced!
	kaCli := NewSub16KHTTPClient(addr, "cdn.example.org", id.PublicBundle(), desync.NewAutoCircular(nil, nil))
	kaCli.SetEvade16KB(false)
	kaSess, err := kaCli.Handshake(ctx)
	if err != nil {
		t.Fatalf("Keep-Alive Handshake failed: %v", err)
	}
	defer kaSess.Close()
	go kaCli.Run(ctx, kaSess, 2)

	stKA, err := kaSess.OpenStream(ctx, "echo.local:80")
	if err != nil {
		t.Fatalf("Keep-Alive OpenStream: %v", err)
	}
	go func() {
		_, _ = stKA.Write(payload)
		_ = stKA.CloseWrite()
	}()
	echoedKA, err := io.ReadAll(stKA)
	if err != nil || !bytes.Equal(echoedKA, payload) {
		t.Fatalf("Keep-Alive echo mismatch: err=%v got=%d", err, len(echoedKA))
	}
	if kaCli.CarriersOpened.Load() > 12 {
		t.Fatalf("expected Keep-Alive mode to reuse TCP sockets (<=12), opened %d", kaCli.CarriersOpened.Load())
	}
	t.Logf("WAN Keep-Alive mode echoed 64KB using only %d TCP sockets (vs %d in strict Sub-16KB mode)",
		kaCli.CarriersOpened.Load(), cli.CarriersOpened.Load())
}

func TestSessionStoreTTLAndLRUEviction(t *testing.T) {
	id, _ := mcrypto.GenerateServerIdentity()
	store := NewSessionStoreWithLimits(id, shaper.DefaultAntiTSPU(), 500*time.Millisecond, 2, nil)
	defer store.CloseAll()

	makeSess := func() *session.Session {
		var sid [mcrypto.SessionIDSize]byte
		_, _ = rand.Read(sid[:])
		initWire, _, _ := mcrypto.ClientStartHandshake(id.PublicBundle(), sid, nil)
		_, keys, gotSID, _, _ := mcrypto.ServerProcessHandshake(id, initWire, nil)
		s, _ := session.NewSession(gotSID, keys, false, shaper.DefaultAntiTSPU())
		return s
	}

	s1 := makeSess()
	s2 := makeSess()
	s3 := makeSess()
	store.Put(s1)
	time.Sleep(20 * time.Millisecond)
	store.Put(s2)
	time.Sleep(20 * time.Millisecond)
	// Exceeding MaxSessions=2 MUST evict oldest session (s1)!
	store.Put(s3)
	if store.Count() != 2 || store.Get(s1.ID) != nil {
		t.Fatalf("expected LRU eviction of s1 (MaxSessions=2), count=%d s1Exists=%v", store.Count(), store.Get(s1.ID) != nil)
	}

	// Wait past IdleTimeout=500ms -> remaining sessions MUST be garbage-collected automatically!
	time.Sleep(750 * time.Millisecond)
	if store.Count() != 0 {
		t.Fatalf("expected all idle sessions evicted after TTL, remaining=%d", store.Count())
	}
	t.Logf("SessionStore GC verified: evicted=%d, active=%d (zero memory leak)", store.EvictedTotal(), store.Count())
}

func TestUTLSChromeFingerprintUDPCPSAndAsymSplit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	pol := shaper.DefaultAntiTSPU()
	pol.JitterMinMs, pol.JitterMaxMs = 0, 0
	store := NewSessionStore(id, pol, startEchoSessionHandler(ctx))
	defer store.CloseAll()

	// A. Genuine uTLS Chrome ClientHello inspection + TLS 1.3 transfer!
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

	// Intercept first raw TLS ClientHello bytes on wire to prove it's Chrome uTLS (contains GREASE), NOT Go stdlib!
	snifferLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chSniffed := make(chan []byte, 4)
	go func() {
		defer snifferLn.Close()
		for {
			c, err := snifferLn.Accept()
			if err != nil {
				return
			}
			go func(cli net.Conn) {
				defer cli.Close()
				up, err := net.Dial("tcp", tlsLn.Addr().String())
				if err != nil {
					return
				}
				defer up.Close()
				buf := make([]byte, 4096)
				// Read enough split chunks to inspect ClientHello record
				var acc []byte
				for len(acc) < 300 {
					_ = cli.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
					n, rErr := cli.Read(buf)
					if n > 0 {
						acc = append(acc, buf[:n]...)
						_, _ = up.Write(buf[:n])
					}
					if rErr != nil {
						break
					}
				}
				_ = cli.SetReadDeadline(time.Time{})
				select {
				case chSniffed <- acc:
				default:
				}
				go func() { _, _ = io.Copy(up, cli) }()
				_, _ = io.Copy(cli, up)
			}(c)
		}
	}()

	tlsCli := NewTLSMimicClient(snifferLn.Addr().String(), "cdn.edge-metrics.net", "chrome", true, id.PublicBundle(), nil)
	tlsSess, err := tlsCli.Handshake(ctx)
	if err != nil {
		t.Fatalf("uTLS-Chrome handshake: %v", err)
	}
	go tlsCli.Run(ctx, tlsSess, 3)

	rawCH := <-chSniffed
	if !containsTLSGREASE(rawCH) {
		t.Fatalf("ClientHello (%dB) did NOT contain RFC 8701 GREASE values — browser uTLS fingerprint missing!", len(rawCH))
	}

	st1, err := tlsSess.OpenStream(ctx, "tls.test:443")
	if err != nil {
		t.Fatalf("uTLS OpenStream: %v", err)
	}
	msg1 := bytes.Repeat([]byte("MIRAGE-UTLS-CHROME-"), 1200)
	go func() { _, _ = st1.Write(msg1); _ = st1.CloseWrite() }()
	got1, _ := io.ReadAll(st1)
	if !bytes.Equal(got1, msg1) {
		t.Fatalf("uTLS-Mimic echo mismatch")
	}
	_ = tlsSess.Close()
	t.Logf("uTLS Chrome verified (ClientHello %dB with GREASE!) & echoed %dB across %d sockets",
		len(rawCH), len(msg1), tlsCli.CarriersOpened.Load())

	// B. UDP-CPS Carrier (unlinkable per-packet masked SessionID + CPS I1-I3)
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
	msg2 := bytes.Repeat([]byte("MIRAGE-UDP-CPS-V2-"), 600)
	go func() { _, _ = st2.Write(msg2); _ = st2.CloseWrite() }()
	got2, _ := io.ReadAll(st2)
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("UDP-CPS echo mismatch")
	}
	_ = udpSess.Close()
	t.Logf("UDP-CPS v2 echoed %dB cleanly (decoys absorbed=%d)", len(msg2), udpSrv.SilentDropsCount.Load())

	// C. Asymmetric Split Carrier (XHTTP-style separate Uplink & Downlink)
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
	msg3 := bytes.Repeat([]byte("MIRAGE-ASYM-V2-"), 1500)
	go func() { _, _ = st3.Write(msg3); _ = st3.CloseWrite() }()
	got3, _ := io.ReadAll(st3)
	if !bytes.Equal(got3, msg3) {
		t.Fatalf("AsymSplit echo mismatch")
	}
	_ = asymSess.Close()
	t.Logf("AsymSplit echoed %dB cleanly (up=%d down=%d sockets)",
		len(msg3), asymCli.Uplink.CarriersOpened.Load(), asymCli.Downlink.CarriersOpened.Load())
}
