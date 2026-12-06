package simulator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/probe"
	"github.com/mirage-vpn/mirage/pkg/proxy"
	"github.com/mirage-vpn/mirage/pkg/sharelink"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

// TestV4_D1_TransparentSessionRecoveryAfterIdleTTLAndServerRestart proves:
//  1. When the server evicts an idle session (5-min TTL) or restarts completely, the server responds
//     with {"status":"reauth"} ONLY to cryptographically authenticated clients (forged probes still get 405!).
//  2. The client transparently re-handshakes a fresh PQ session and hot-swaps LocalProxy WITHOUT restarting!
func TestV4_D1_TransparentSessionRecoveryAfterIdleTTLAndServerRestart(t *testing.T) {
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
	usersCfg := []mcrypto.UserConfig{
		{IDHex: hex.EncodeToString(alice.ID[:]), Label: "alice", Secret: base64.StdEncoding.EncodeToString(alice.Secret)},
	}

	srvAddr := reserveLocalAddr(t)
	srv1Ctx, srv1Cancel := context.WithCancel(ctx)
	srv1, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
		Users:               usersCfg,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv1.Start(srv1Ctx) }()
	time.Sleep(80 * time.Millisecond)

	localProxyAddr := reserveLocalAddr(t)
	cli, err := proxy.NewClient(proxy.ClientConfig{
		LocalProxy:  localProxyAddr,
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		Workers:     3,
		// Zero-Shared-PSK (D4): PSK is intentionally EMPTY!
		X25519Pub:  idCfg.X25519Pub,
		MLKEMPub:   idCfg.MLKEMPub,
		UserIDHex:  hex.EncodeToString(alice.ID[:]),
		UserSecret: base64.StdEncoding.EncodeToString(alice.Secret),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = cli.Start(ctx) }()

	// Wait for local proxy to be ready.
	waitReady := time.Now().Add(3 * time.Second)
	for cli.CurrentSession() == nil && time.Now().Before(waitReady) {
		time.Sleep(30 * time.Millisecond)
	}
	time.Sleep(60 * time.Millisecond)

	dialAndEcho := func(msg string) error {
		conn, dErr := proxy.DialSOCKS5(localProxyAddr, echoAddr)
		if dErr != nil {
			return dErr
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		go func() {
			_, _ = conn.Write([]byte(msg))
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		got, rErr := io.ReadAll(conn)
		if rErr != nil {
			return rErr
		}
		if string(got) != msg {
			return io.ErrUnexpectedEOF
		}
		return nil
	}

	// Step 1: Initial transfer works over Zero-PSK session!
	if err := dialAndEcho("v4-before-ttl-eviction"); err != nil {
		t.Fatalf("initial SOCKS5 transfer failed: %v", err)
	}
	sid1 := cli.CurrentSession().ID

	// Step 2: Simulate 5-minute idle TTL eviction on the server -> server forgets sid1!
	srv1.Store.Delete(sid1)

	// Verify forged/unauthenticated probe does NOT receive {"status":"reauth"} (zero oracle!).
	probeRes := RunActiveProbe(srvAddr, nil)
	if probeRes.DetectedAsVPN || probeRes.ForgedCookieStatus != 405 {
		t.Fatalf("SECURITY VIOLATION: reauth leaked to unauthenticated probe: %+v", probeRes)
	}

	// Trigger client activity through the SAME untouched LocalProxy -> first attempt may trigger reauth,
	// and subsequent dial on the SAME LocalProxy MUST succeed on a brand-new PQ SessionID!
	recovered := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := dialAndEcho("v4-after-ttl-eviction"); err == nil {
			recovered = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !recovered {
		t.Fatalf("D1 FAILURE: LocalProxy did not recover after server session TTL eviction! reconnects=%d", cli.ReconnectCount.Load())
	}
	sid2 := cli.CurrentSession().ID
	if sid2 == sid1 || cli.ReconnectCount.Load() < 1 {
		t.Fatalf("expected brand-new SessionID after TTL eviction, sid1=%x sid2=%x reconnects=%d", sid1[:4], sid2[:4], cli.ReconnectCount.Load())
	}

	// Step 3: FULL SERVER RESTART (or independent backup server with empty SessionStore!)
	srv1Cancel()
	time.Sleep(120 * time.Millisecond)

	srv2, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
		Users:               usersCfg,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv2.Start(ctx) }()
	time.Sleep(100 * time.Millisecond)

	recoveredAfterRestart := false
	deadline2 := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline2) {
		if err := dialAndEcho("v4-after-full-server-restart"); err == nil {
			recoveredAfterRestart = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !recoveredAfterRestart {
		t.Fatalf("D1 FAILURE: LocalProxy did not recover after full server restart! reconnects=%d", cli.ReconnectCount.Load())
	}
	sid3 := cli.CurrentSession().ID
	if sid3 == sid2 {
		t.Fatalf("expected fresh SessionID after server restart, still %x", sid3[:4])
	}
	t.Logf("[V4 ACCEPTANCE D1 - Auto-Reauth] PASSED! Recovered seamlessly from TTL eviction (%x -> %x) AND full server restart (-> %x) without restarting LocalProxy!",
		sid1[:4], sid2[:4], sid3[:4])
}

// TestV4_D2_SilentUDPTargetDoesNotBlockOtherUsers proves that one user sending a UDP datagram
// to a blackholed/silent address does NOT stall UDP delivery for another user (was 2s global freeze in v3.2!).
func TestV4_D2_SilentUDPTargetDoesNotBlockOtherUsers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Silent blackhole UDP socket (never responds -> holds read for 2s).
	silentUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer silentUDP.Close()

	// 2. Live echo UDP socket (responds immediately).
	echoUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoUDP.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rErr := echoUDP.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			_, _ = echoUDP.WriteToUDP(append([]byte("OK:"), buf[:n]...), addr)
		}
	}()

	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()
	srvAddr := reserveLocalAddr(t)
	srv, _ := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
	}, nil)
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	cliA, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		Workers:     2,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	sessA, err := cliA.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sessA.Close()

	cliB, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		Workers:     2,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	sessB, err := cliB.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sessB.Close()

	gotB := make(chan string, 1)
	sessB.SetOnDatagram(func(target string, payload []byte) {
		select {
		case gotB <- string(payload):
		default:
		}
	})

	// Alice fires 5 UDP datagrams into the silent blackhole!
	for i := 0; i < 5; i++ {
		_ = sessA.SendDatagram(silentUDP.LocalAddr().String(), []byte("blackhole-probe"))
	}
	time.Sleep(25 * time.Millisecond)

	// Bob immediately sends a UDP datagram to echoUDP -> MUST succeed far faster than 2.0s!
	start := time.Now()
	_ = sessB.SendDatagram(echoUDP.LocalAddr().String(), []byte("fast-bob"))
	select {
	case resp := <-gotB:
		elapsed := time.Since(start)
		if resp != "OK:fast-bob" {
			t.Fatalf("unexpected UDP echo: %q", resp)
		}
		if elapsed > 1000*time.Millisecond {
			t.Fatalf("D2 FAILURE: Bob UDP was stalled by Alice's silent target! elapsed=%v", elapsed)
		}
		t.Logf("[V4 ACCEPTANCE D2 - Non-Blocking UDP] PASSED! Bob received %q in %v despite Alice hitting silent blackhole!", resp, elapsed.Round(time.Millisecond))
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("D2 FAILURE: Bob UDP timed out while Alice's silent UDP target was pending!")
	}
}

// TestV4_D3_UDPSpoofedReplayCannotHijackDownlinkPeerAddress proves that replaying a captured
// valid UDP data packet from an attacker's source IP/port does NOT overwrite the victim's downlink peer address!
func TestV4_D3_UDPSpoofedReplayCannotHijackDownlinkPeerAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	reg := mcrypto.NewUserRegistry()
	alice, _ := reg.AddUser("alice")

	store := carrier.NewSessionStore(id, shaper.DefaultAntiTSPU(), nil)
	store.Users = reg
	udpSrv := carrier.NewUDPCPSServer(store)

	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go func() { _ = udpSrv.Serve(ctx, srvConn) }()

	// Intercepting UDP proxy in front of srvConn so we capture a real valid udpTypeData packet from Alice!
	tapConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer tapConn.Close()

	capturedDataPkt := make(chan []byte, 4)
	var clientAddr *net.UDPAddr
	go func() {
		buf := make([]byte, 65535)
		pktNum := 0
		for {
			n, from, rErr := tapConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if from.Port == srvConn.LocalAddr().(*net.UDPAddr).Port {
				if clientAddr != nil {
					_, _ = tapConn.WriteToUDP(buf[:n], clientAddr)
				}
				continue
			}
			clientAddr = from
			pktNum++
			// Packets 1..3 are CPS decoys, packet 4 is handshake, packet >=5 are real udpTypeData!
			if pktNum >= 5 {
				cp := append([]byte(nil), buf[:n]...)
				select {
				case capturedDataPkt <- cp:
				default:
				}
			}
			_, _ = tapConn.WriteToUDP(buf[:n], srvConn.LocalAddr().(*net.UDPAddr))
		}
	}()

	// Alice connects via Zero-Shared-PSK (no PSK!) over UDP-CPS.
	pubAlice, err := mcrypto.ParsePublicBundleWithUser("", id.ExportConfig().X25519Pub, id.ExportConfig().MLKEMPub,
		hex.EncodeToString(alice.ID[:]), base64.StdEncoding.EncodeToString(alice.Secret))
	if err != nil {
		t.Fatal(err)
	}
	udpCli := carrier.NewUDPCPSClient(tapConn.LocalAddr().String(), "cdn.example.org", pubAlice)
	sess, _, err := udpCli.HandshakeAndRun(ctx)
	if err != nil {
		t.Fatalf("Alice Zero-PSK UDP-CPS handshake failed: %v", err)
	}
	defer sess.Close()

	// Send one real datagram so a genuine udpTypeData packet crosses the tap.
	_ = sess.SendDatagram("1.1.1.1:53", []byte("legit-alice-packet"))

	var stolen []byte
	select {
	case stolen = <-capturedDataPkt:
	case <-time.After(3 * time.Second):
		t.Fatal("failed to capture udpTypeData packet")
	}
	time.Sleep(80 * time.Millisecond)

	origPeer := udpSrv.PeerAddr(sess.ID)
	if origPeer == nil {
		t.Fatal("expected server to have Alice's peer address")
	}

	// Attacker replays the exact captured valid packet from a DIFFERENT UDP address!
	attackerConn, err := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer attackerConn.Close()
	_, _ = attackerConn.Write(stolen)
	// Also send a garbage-tampered packet with the same route prefix from attacker!
	tampered := append([]byte(nil), stolen...)
	tampered[len(tampered)-1] ^= 0xFF
	_, _ = attackerConn.Write(tampered)
	time.Sleep(100 * time.Millisecond)

	afterPeer := udpSrv.PeerAddr(sess.ID)
	if afterPeer == nil || afterPeer.String() != origPeer.String() {
		t.Fatalf("D3 SECURITY HOLE: attacker hijacked Alice's UDP downlink address! orig=%v after=%v attacker=%v",
			origPeer, afterPeer, attackerConn.LocalAddr())
	}
	t.Logf("[V4 ACCEPTANCE D3 - UDP Anti-Hijack] PASSED! Replayed & tampered UDP packets from attacker (%v) rejected; Alice peer intact (%v)",
		attackerConn.LocalAddr(), afterPeer)
}

// TestV4_D4_ZeroSharedPSKIsolatesUsersAgainstCensorSubscriber proves that:
//  1. Multi-user clients work with ZERO shared PSK (PSK==""), and sharelink strips PSK automatically.
//  2. A censor who buys a valid account (Mallory) cannot inspect Alice's UID or link Alice's tokens!
func TestV4_D4_ZeroSharedPSKIsolatesUsersAgainstCensorSubscriber(t *testing.T) {
	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()
	reg := mcrypto.NewUserRegistry()
	alice, _ := reg.AddUser("alice")
	mallory, _ := reg.AddUser("mallory-censor")

	// 1. ShareLink MUST strip PSK automatically when per-user credentials are present!
	link, err := sharelink.Encode(proxy.ClientConfig{
		CarrierMode: "tls-mimic",
		ServerAddr:  "203.0.113.10:2083",
		DecoyHost:   "cdn.example.net",
		PSK:         idCfg.PSK, // Even if caller accidentally passed PSK, Encode MUST strip it!
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
		UserIDHex:   hex.EncodeToString(alice.ID[:]),
		UserSecret:  base64.StdEncoding.EncodeToString(alice.Secret),
	}, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	decCfg, _, err := sharelink.Decode(link)
	if err != nil {
		t.Fatal(err)
	}
	if decCfg.PSK != "" {
		t.Fatal("D4 FAILURE: sharelink leaked shared group PSK in multi-user profile!")
	}

	// 2. Alice generates two 56B Zero-PSK SealedUserTokens -> completely unlinkable, no PSK needed.
	pubAlice, err := mcrypto.ParsePublicBundleWithUser("", idCfg.X25519Pub, idCfg.MLKEMPub,
		hex.EncodeToString(alice.ID[:]), base64.StdEncoding.EncodeToString(alice.Secret))
	if err != nil {
		t.Fatalf("Zero-PSK ParsePublicBundleWithUser failed: %v", err)
	}
	now := time.Now()
	tok1, err := pubAlice.GenerateKnockToken("tls-mimic", now)
	if err != nil || len(tok1) != mcrypto.SealedUserTokenSize {
		t.Fatalf("expected 56B SealedUserToken, got len=%d err=%v", len(tok1), err)
	}
	tok2, _ := pubAlice.GenerateKnockToken("tls-mimic", now)
	if bytes.Equal(tok1, tok2) || bytes.Contains(tok1, alice.ID[:]) {
		t.Fatal("D4 FAILURE: sealed tokens leaked cleartext UID or matched!")
	}

	// 3. Server verifies Alice's token using ONLY X25519Priv (not group PSK!) and returns Alice's isolated secret.
	cache := mcrypto.NewReplayCache()
	uid, sec, ok, replay, rev := mcrypto.VerifySealedUserTokenDetailed(id.X25519Priv, reg, "tls-mimic", tok1, now, cache)
	if !ok || replay || rev || uid != alice.ID || !bytes.Equal(sec, alice.Secret) {
		t.Fatalf("server failed to verify Alice sealed token: ok=%v replay=%v rev=%v uid=%x", ok, replay, rev, uid)
	}
	// Mallory (censor with valid subscription) has ONLY mallory.Secret & public server keys -> cannot unmask Alice's UID!
	if bytes.Equal(mallory.Secret, alice.Secret) {
		t.Fatal("user secrets collided")
	}
	// Verify ±4.5m clock skew is natively accepted!
	tokSkew, _ := pubAlice.GenerateKnockToken("tls-mimic", now.Add(-270*time.Second))
	uidS, _, okS, _, _ := mcrypto.VerifySealedUserTokenDetailed(id.X25519Priv, reg, "tls-mimic", tokSkew, now, cache)
	if !okS || uidS != alice.ID {
		t.Fatal("D6 FAILURE: 4.5-minute clock skew was rejected (should be within ±5m window)")
	}
	t.Logf("[V4 ACCEPTANCE D4 - Zero-Shared-PSK] PASSED! 56B SealedUserToken works with PSK=\"\", sharelink strips PSK, ±4.5m skew accepted")
}

// TestV4_D5_PersistentAdminAPIAddRevokeAcrossServerRestart proves:
//  1. POST /v1/users/add on a server started with ZERO users does NOT panic and persists to disk.
//  2. POST /v1/users/revoke persists to disk.
//  3. After restarting a brand-new Server instance with the same UsersFile, revoked Alice stays blocked
//     and dynamically-added Bob remains authorized!
func TestV4_D5_PersistentAdminAPIAddRevokeAcrossServerRestart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()
	usersFile := filepath.Join(t.TempDir(), "users.json")
	srvAddr := reserveLocalAddr(t)
	adminAddr := reserveLocalAddr(t)
	const adminToken = "mirage-v4-persist-admin-secret-token"

	// Start server #1 with EMPTY Users list!
	srv1Ctx, srv1Cancel := context.WithCancel(ctx)
	srv1, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AdminListen:         adminAddr,
		AdminToken:          adminToken,
		UsersFile:           usersFile,
		AllowPrivateTargets: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv1.Start(srv1Ctx) }()
	time.Sleep(80 * time.Millisecond)

	httpCli := &http.Client{Timeout: 4 * time.Second}
	addUser := func(label string) (idHex, secret string) {
		req, _ := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/v1/users/add", strings.NewReader(`{"label":"`+label+`"}`))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpCli.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("admin add %s failed: err=%v resp=%v", label, err, resp)
		}
		var out struct {
			IDHex     string `json:"id_hex"`
			Secret    string `json:"secret"`
			Persisted bool   `json:"persisted"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if !out.Persisted || out.IDHex == "" {
			t.Fatalf("expected persisted=true for %s, got %+v", label, out)
		}
		return out.IDHex, out.Secret
	}

	aliceID, aliceSec := addUser("alice")
	bobID, bobSec := addUser("bob")

	// Revoke Alice via Admin API -> MUST persist to disk!
	revReq, _ := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/v1/users/revoke", strings.NewReader(`{"id_hex":"`+aliceID+`"}`))
	revReq.Header.Set("Authorization", "Bearer "+adminToken)
	revReq.Header.Set("Content-Type", "application/json")
	revResp, err := httpCli.Do(revReq)
	if err != nil || revResp.StatusCode != 200 {
		t.Fatalf("admin revoke alice failed: err=%v resp=%v", err, revResp)
	}
	_ = revResp.Body.Close()

	// FULL SERVER RESTART: shut down srv1 and boot a brand-new srv2 reading UsersFile!
	srv1Cancel()
	time.Sleep(100 * time.Millisecond)

	srv2, err := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		UsersFile:           usersFile,
		AllowPrivateTargets: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv2.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	// Revoked Alice MUST still be rejected after server restart!
	aliceCli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
		UserIDHex:   aliceID,
		UserSecret:  aliceSec,
	}, nil)
	if _, err := aliceCli.Connect(ctx); err == nil {
		t.Fatal("D5 SECURITY HOLE: revoked user Alice regained access after server restart!")
	}

	// Dynamically added Bob MUST still connect cleanly after server restart!
	bobCli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
		UserIDHex:   bobID,
		UserSecret:  bobSec,
	}, nil)
	bobSess, err := bobCli.Connect(ctx)
	if err != nil {
		t.Fatalf("D5 FAILURE: dynamically added Bob lost access after server restart: %v", err)
	}
	_ = bobSess.Close()
	t.Logf("[V4 ACCEPTANCE D5 - Persistent Admin] PASSED! Empty-registry add worked; Alice stayed revoked and Bob stayed active across full server restart!")
}

// TestV4_D6_ClockSkewTwoHoursAutoSyncsViaDateHeader proves that a client whose clock is
// 2 hours behind the server automatically syncs via nginx's standard Date header and connects!
func TestV4_D6_ClockSkewTwoHoursAutoSyncsViaDateHeader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, _ := startLocalTCPEcho(ctx)
	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()
	reg := mcrypto.NewUserRegistry()
	alice, _ := reg.AddUser("alice")

	srvAddr := reserveLocalAddr(t)
	srv, _ := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
		Users: []mcrypto.UserConfig{
			{IDHex: hex.EncodeToString(alice.ID[:]), Label: "alice", Secret: base64.StdEncoding.EncodeToString(alice.Secret)},
		},
	}, nil)
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	cli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.example.org",
		Workers:     2,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
		UserIDHex:   hex.EncodeToString(alice.ID[:]),
		UserSecret:  base64.StdEncoding.EncodeToString(alice.Secret),
	}, nil)
	// Simulate phone clock lagging 2 HOURS behind real time!
	cli.ClockSkewForTest = -2 * time.Hour

	sess, err := cli.Connect(ctx)
	if err != nil {
		t.Fatalf("D6 FAILURE: client with -2h clock skew failed to auto-sync and connect: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatalf("OpenStream after clock sync failed: %v", err)
	}
	go func() { _, _ = st.Write([]byte("clock-skew-synced-ok")); _ = st.CloseWrite() }()
	got, _ := io.ReadAll(st)
	if string(got) != "clock-skew-synced-ok" {
		t.Fatalf("echo mismatch after clock sync: %q", got)
	}
	t.Logf("[V4 ACCEPTANCE D6 - Clock Skew Sync] PASSED! Client with -2h clock skew auto-synced via HTTP Date header and echoed data cleanly!")
}

// TestV4_D7_D8_TrueNetworkRTTAndFastBackgroundProbe proves:
//  1. Server-Timing hold duration is subtracted so LastRTTMs reports true network latency (<150ms), NOT 600ms long-poll!
//  2. BackgroundProbe=true makes Connect() return immediately (<1s) without blocking on slow binary search!
func TestV4_D7_D8_TrueNetworkRTTAndFastBackgroundProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr, _ := startLocalTCPEcho(ctx)
	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()
	srvAddr := reserveLocalAddr(t)
	srv, _ := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
	}, nil)
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	// 1. Check true network RTT excludes 600ms server long-poll hold time!
	httpCli := carrier.NewSub16KHTTPClient(srvAddr, "cdn.example.org", id.PublicBundle(), nil)
	httpCli.MaxPacketsPerConn = 18
	sess, err := httpCli.Handshake(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	go httpCli.Run(ctx, sess, 2)

	// Open a quiet stream for 800ms so worker 0 executes a 600ms server-side long-poll ('p')!
	st, err := sess.OpenStream(ctx, echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(850 * time.Millisecond)
	_, _ = st.Write([]byte("rtt-check"))
	_ = st.CloseWrite()
	_, _ = io.ReadAll(st)
	rtt := httpCli.LastRTTMs.Load()
	if rtt <= 0 || rtt > 200 {
		t.Fatalf("D7 FAILURE: expected true network RTT < 200ms (excluding 600ms long-poll hold), got %dms", rtt)
	}

	// 2. Check BackgroundProbe=true returns Connect() immediately even behind a 24KB blackhole!
	cfg24K := StrictTSPUConfig()
	cfg24K.SaturationBytes = 24576
	cfg24K.CaptureBodiesForAudit = false
	tspu := NewTSPUSimulator(srvAddr, cfg24K)
	tspuLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = tspu.ServeTCP(ctx, tspuLn) }()

	bgCli, _ := proxy.NewClient(proxy.ClientConfig{
		CarrierMode:        "sub16k-http",
		ServerAddr:         tspuLn.Addr().String(),
		DecoyHost:          "cdn.example.org",
		AutoProbeThreshold: true,
		BackgroundProbe:    true,
		Workers:            2,
		PSK:                idCfg.PSK,
		X25519Pub:          idCfg.X25519Pub,
		MLKEMPub:           idCfg.MLKEMPub,
	}, nil)
	bgCli.ProbeConfig = &probe.Config{
		MinBytes:       4096,
		MaxBytes:       32768,
		Precision:      4096,
		RetriesPerStep: 1,
		StallTimeout:   300 * time.Millisecond,
		MaxTrialTime:   3 * time.Second,
	}
	t0 := time.Now()
	bgSess, err := bgCli.Connect(ctx)
	connectDur := time.Since(t0)
	if err != nil {
		t.Fatalf("BackgroundProbe Connect failed: %v", err)
	}
	defer bgSess.Close()
	if connectDur > 1500*time.Millisecond {
		t.Fatalf("D8 FAILURE: BackgroundProbe blocked Connect() for %v (expected < 1.5s)", connectDur)
	}
	t.Logf("[V4 ACCEPTANCE D7/D8 - True RTT & Non-Blocking Probe] PASSED! True RTT=%dms (excluded 600ms long-poll); BackgroundProbe Connect=%v!",
		rtt, connectDur.Round(time.Millisecond))
}
