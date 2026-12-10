package carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/probe"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

const (
	carrierTagHTTP = "sub16k-http"
	httpHeaderEst  = 820
	keepAliveCap   = 256 * 1024 // Reuse keep-alive socket up to 256KB when NOT in 16KB-evasion mode
)

var decoyURIs = []string{
	"/api/v2/telemetry/events",
	"/cdn/static/metrics.json",
	"/v1/rum/beacon",
	"/assets/manifest/sync",
	"/api/edge/health",
}

var decoyUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0",
}

func randomPick(list []string) string {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return list[int(b[0])%len(list)]
}

func jitterDuration(base time.Duration) time.Duration {
	var b [2]byte
	_, _ = rand.Read(b[:])
	// ±25% jitter to prevent periodic beaconing signatures.
	factor := 0.75 + (float64(binary.BigEndian.Uint16(b[:]))/65535.0)*0.50
	return time.Duration(float64(base) * factor)
}

func entropyExpansionFactor(m entropy.Mode) float64 {
	switch m {
	case entropy.ModeASCIIPrintable:
		return 2.45
	case entropy.ModeJSONMimic:
		return 1.60
	case entropy.ModeBalanced:
		return 1.42
	default:
		return 1.04
	}
}

// encodeGID packs (maskedSessionID 16B | reqType 1B | entropyMode 1B | maxDownBytes 2B) = 20B into base64url.
func encodeGID(maskedSID [mcrypto.SessionIDSize]byte, reqType byte, entMode entropy.Mode, maxDown uint16) string {
	var buf [20]byte
	copy(buf[0:16], maskedSID[:])
	buf[16] = reqType
	buf[17] = byte(entMode)
	binary.BigEndian.PutUint16(buf[18:20], maxDown)
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

func decodeGID(val string) (maskedSID [mcrypto.SessionIDSize]byte, reqType byte, entMode entropy.Mode, maxDown uint16, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(val)
	if err != nil || len(raw) != 20 {
		return maskedSID, 0, 0, 0, errors.New("invalid gid")
	}
	copy(maskedSID[:], raw[0:16])
	reqType = raw[16]
	entMode = entropy.Mode(raw[17])
	maxDown = binary.BigEndian.Uint16(raw[18:20])
	return maskedSID, reqType, entMode, maxDown, nil
}

// Sub16KHTTPServer accepts both short-lived Sub-16KB (Connection: close) and high-throughput
// HTTP/1.1 Keep-Alive carriers, redirecting all unauthorized probes through RFC-accurate SilentMirror.
type Sub16KHTTPServer struct {
	Store               *SessionStore
	Sentinel            *sentinel.ProbeSentinel
	DecoyAddr           string
	CarrierTag          string
	TLSConfig           *tls.Config
	ActiveProbesBlocked atomic.Uint64
	RequestsHandled     atomic.Uint64
}

func NewSub16KHTTPServer(store *SessionStore, decoyAddr string) *Sub16KHTTPServer {
	return &Sub16KHTTPServer{
		Store:      store,
		DecoyAddr:  decoyAddr,
		CarrierTag: carrierTagHTTP,
	}
}

func (s *Sub16KHTTPServer) Serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go s.handleConn(ctx, conn)
	}
}

type teeReader struct {
	r   io.Reader
	buf *bytes.Buffer
}

func (t *teeReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 && t.buf != nil {
		t.buf.Write(p[:n])
	}
	return n, err
}

func (s *Sub16KHTTPServer) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	var captured bytes.Buffer
	tr := &teeReader{r: conn, buf: &captured}
	br := bufio.NewReaderSize(tr, 4096)
	authedConn := false
	mirror := func(req *http.Request) {
		// Once authenticated, never forward bytes from a previous request
		// to the decoy on a later authorization or parsing failure.
		if !authedConn && ctx.Err() == nil {
			SilentMirror(conn, captured.Bytes(), req, s.DecoyAddr)
		}
	}

	for {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			if !authedConn {
				// First request was malformed / raw binary garbage -> genuine nginx 400 Bad Request (or DecoyAddr)!
				s.ActiveProbesBlocked.Add(1)
				if s.Sentinel != nil {
					s.Sentinel.RecordProbe(conn.RemoteAddr().String(), sentinel.ProbeGarbage, time.Now())
				}
				mirror(nil)
				return
			}
			_ = conn.Close()
			return
		}

		gaCookie, err1 := req.Cookie("_ga")
		gidCookie, err2 := req.Cookie("_gid")
		if err1 != nil || err2 != nil {
			s.ActiveProbesBlocked.Add(1)
			mirror(req)
			return
		}

		token, err := base64.RawURLEncoding.DecodeString(gaCookie.Value)
		if err != nil {
			s.ActiveProbesBlocked.Add(1)
			if s.Sentinel != nil {
				s.Sentinel.RecordProbe(conn.RemoteAddr().String(), sentinel.ProbeForgedCookie, time.Now())
			}
			mirror(req)
			return
		}
		auth := s.Store.VerifyStealthAccess(s.CarrierTag, token, time.Now())
		if !auth.Allowed {
			s.ActiveProbesBlocked.Add(1)
			if s.Sentinel != nil {
				kind := sentinel.ProbeForgedCookie
				if auth.IsReplay {
					kind = sentinel.ProbeReplayAttack
				} else if auth.Revoked {
					kind = sentinel.ProbeRevokedUser
				}
				s.Sentinel.RecordProbe(conn.RemoteAddr().String(), kind, time.Now())
			}
			mirror(req)
			return
		}

		maskedSID, reqType, entMode, maxDownWire, err := decodeGID(gidCookie.Value)
		if err != nil {
			s.ActiveProbesBlocked.Add(1)
			mirror(req)
			return
		}

		maxBodyRead := int64(65536)
		if reqType == 'b' {
			maxBodyRead = 262144 // Allow up to 256KB for active binary threshold calibration probes!
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, maxBodyRead+1))
		if err != nil || int64(len(body)) > maxBodyRead {
			_ = conn.Close()
			return
		}

		_ = req.Body.Close()
		s.RequestsHandled.Add(1)

		keepAlive := strings.EqualFold(req.Header.Get("Connection"), "keep-alive")

		switch reqType {
		case 'b': // Stealth live binary threshold calibration (no ?cal=1, no X-Probe-Size, no abcdefghij!)
			if req.Method == http.MethodGet {
				// Target byte count is encoded stealthily inside _gid's 2-byte field as (bytes / 16).
				reqBytes := int(maxDownWire) * 16
				if reqBytes < 1024 {
					reqBytes = 4096
				}
				if reqBytes > 131072 {
					reqBytes = 131072
				}
				// Generate randomized IND-CPA printable ASCII via the user's isolated AuthKey entropy codec!
				rawNeeded := (reqBytes * 3) / 4
				if rawNeeded < 64 {
					rawNeeded = 64
				}
				rawRnd := make([]byte, rawNeeded)
				_, _ = rand.Read(rawRnd)
				fill := entropy.NewCodec(auth.AuthKey).Encode(entropy.ModeBalanced, rawRnd)
				if len(fill) > reqBytes {
					fill = fill[:reqBytes]
				}
				s.writeHTTP200(conn, fill, false, false, 0)
			} else {
				// Uplink calibration: normal JSON ack identical to regular uplink requests.
				s.writeHTTP200(conn, []byte(`{"status":"ok"}`), false, false, 0)
			}
			_ = conn.Close()
			return

		case 'h': // 1-RTT PQ Hybrid Handshake (bound to isolated AuthKey in multi-user mode!)
			hsCodec := entropy.NewCodec(auth.AuthKey)
			initWire, decErr := hsCodec.Decode(entMode, body)
			if decErr != nil {
				s.ActiveProbesBlocked.Add(1)
				mirror(req)
				return
			}
			polBytes, _ := s.Store.DefaultPolicy.Marshal()
			acceptWire, keys, sid, clientMeta, hsErr := mcrypto.ServerProcessHandshakeWithAuth(s.Store.Identity, auth.AuthKey, initWire, polBytes)
			if hsErr != nil {
				s.ActiveProbesBlocked.Add(1)
				mirror(req)
				return
			}
			sess, sErr := session.NewSession(sid, keys, false, s.Store.DefaultPolicy)
			if sErr != nil {
				_ = conn.Close()
				return
			}
			sess.UsePullTransport()
			if !s.Store.PutForUser(sess, auth.UserID, auth.HasUser, clientMeta) {
				return
			}

			respBody := hsCodec.Encode(entMode, acceptWire)
			s.writeHTTP200(conn, respBody, false, false, 0)
			_ = conn.Close()
			return

		case 'd', 'u', 'p':
			sid := MaskSessionID(auth.AuthKey, token, maskedSID)
			sess, denied := s.Store.sessionForAccess(sid, auth)
			if denied {
				s.ActiveProbesBlocked.Add(1)
				mirror(req)
				return
			}
			if sess == nil {
				// SECURITY (D1): auth.Allowed is ALREADY cryptographically verified above!
				// Unauthenticated probes NEVER reach this line (they hit SilentMirror).
				// Tell the legitimate client to transparently re-handshake (idle TTL expiry, server restart,
				// or migration to an independent backup server)!
				s.writeHTTPReauth(conn, keepAlive)
				if !keepAlive {
					_ = conn.Close()
					return
				}
				continue
			}
			authedConn = true
			tr.buf = nil
			captured = bytes.Buffer{}
			sess.Touch()

			if len(body) > 0 {
				packed, decErr := sess.Codec().Decode(entMode, body)
				if decErr == nil {
					pkts, uErr := UnpackBatch(packed)
					if uErr == nil {
						for _, pkt := range pkts {
							_ = sess.IngestWirePacket(pkt)
						}
					}
				}
			}

			if reqType == 'u' {
				s.writeHTTP200(conn, []byte(`{"status":"ok"}`), false, keepAlive, 0)
				if !keepAlive {
					_ = conn.Close()
					return
				}
				continue
			}

			expFactor := entropyExpansionFactor(entMode)
			maxDown := int(maxDownWire)
			if maxDown < 512 {
				maxDown = 4096
			}
			maxRawDown := int(float64(maxDown) / expFactor)
			if maxRawDown < 384 {
				maxRawDown = 384
			}

			waitDur := 25 * time.Millisecond
			if reqType == 'p' {
				// Long-poll gently (up to 600ms) so idle/low-rate streams need very few HTTP requests!
				waitDur = 600 * time.Millisecond
			}
			holdStart := time.Now()
			batch, _ := sess.PopOutboundBatch(ctx, maxRawDown, waitDur)
			holdMs := time.Since(holdStart).Milliseconds()
			var respBody []byte
			if len(batch) > 0 {
				respBody = sess.Codec().Encode(entMode, PackBatch(batch))
			} else {
				respBody = []byte(`{"status":"idle"}`)
			}
			s.writeHTTP200(conn, respBody, sess.HasPendingOutbound(), keepAlive, holdMs)
			if !keepAlive {
				_ = conn.Close()
				return
			}

		default:
			s.ActiveProbesBlocked.Add(1)
			mirror(req)
			return
		}
	}
}

func (s *Sub16KHTTPServer) writeHTTP200(conn net.Conn, body []byte, hasMore bool, keepAlive bool, serverHoldMs int64) {
	etagPrefix := "e"
	if hasMore {
		etagPrefix = "m"
	}
	connHdr := "close"
	if keepAlive {
		connHdr = "keep-alive"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nServer: %s\r\nDate: %s\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-store\r\nServer-Timing: app;dur=%d\r\nETag: \"%s-%x\"\r\nConnection: %s\r\n\r\n",
		ServerBanner(),
		time.Now().UTC().Format(http.TimeFormat),
		len(body),
		serverHoldMs,
		etagPrefix,
		rnd,
		connHdr,
	)
	_, _ = conn.Write([]byte(resp))
	if len(body) > 0 {
		_, _ = conn.Write(body)
	}
}

func (s *Sub16KHTTPServer) writeHTTPReauth(conn net.Conn, keepAlive bool) {
	body := []byte(`{"status":"reauth"}`)
	connHdr := "close"
	if keepAlive {
		connHdr = "keep-alive"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nServer: %s\r\nDate: %s\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-store\r\nServer-Timing: app;dur=0\r\nETag: \"r-%x\"\r\nConnection: %s\r\n\r\n",
		ServerBanner(),
		time.Now().UTC().Format(http.TimeFormat),
		len(body),
		rnd,
		connHdr,
	)
	_, _ = conn.Write([]byte(resp))
	_, _ = conn.Write(body)
}

func parseServerTimingDurMs(hdr string) int64 {
	idx := strings.Index(hdr, "dur=")
	if idx < 0 {
		return 0
	}
	rest := hdr[idx+4:]
	if end := strings.IndexAny(rest, ";, "); end >= 0 {
		rest = rest[:end]
	}
	v, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// DialFunc allows plugging in custom dialers such as browser uTLS (HelloChrome_Auto / HelloFirefox_Auto).
type DialFunc func(ctx context.Context, addr string) (net.Conn, error)

// Sub16KHTTPClient drives an SCL session with:
//   - Zero idle TCP connection spam (event-driven wakeup + exponential backoff when no streams are active)
//   - Adaptive transport mode: HTTP/1.1 Keep-Alive by default for high WAN throughput (60-100ms RTT),
//     OR strict Sub-16KB ephemeral rotation (Evade16KB=true, either pre-configured or auto-activated by AutoCircular on stall!)
//   - Typed network error classification via desync.ClassifyNetError (no fragile string matching).
type Sub16KHTTPClient struct {
	addrMu            sync.RWMutex
	probeMu           sync.RWMutex
	ServerAddr        string
	DecoyHost         string
	Pub               *mcrypto.PublicBundle
	TLSConfig         *tls.Config
	CustomDial        DialFunc
	CarrierTag        string
	SplitPoints       []int
	Circular          *desync.AutoCircular
	Sampler           *shaper.CDNTrafficSampler
	SafeUplinkBudget  int
	MaxPacketsPerConn int // Rotate persistent TCP sockets after N estimated packets (2026 packet-count DPI defense; 0=off)
	ClientASN         uint32
	ProbeConfig       *probe.Config // Optional custom probe config (defaults to probe.DefaultConfig())
	ClockSkewForTest  time.Duration // Optional artificial client clock skew for testing D6 auto-sync
	OnSessionExpired  func(expired *session.Session)

	clockOffset atomic.Int64 // Learned (serverTime - localTime) offset in nanoseconds from HTTP Date header
	evade16KB   atomic.Bool

	// Real-time transport telemetry (used by real ASNOracle reporting — no fake constants!)
	CarriersOpened    atomic.Uint64
	MaxBytesPerSocket atomic.Uint64
	TotalWireBytes    atomic.Uint64
	SuccessRequests   atomic.Uint64
	FailedRequests    atomic.Uint64
	LastRTTMs         atomic.Int64
}

// SwitchEndpoint atomically migrates future connections to a backup endpoint/host (for ProbeSentinel migration).
func (c *Sub16KHTTPClient) SwitchEndpoint(newAddr, newHost string) {
	c.addrMu.Lock()
	if newAddr != "" {
		c.ServerAddr = newAddr
	}
	if newHost != "" {
		c.DecoyHost = newHost
	}
	c.addrMu.Unlock()
}

func (c *Sub16KHTTPClient) currentEndpoint() (string, string) {
	c.addrMu.RLock()
	defer c.addrMu.RUnlock()
	return c.ServerAddr, c.DecoyHost
}

func (c *Sub16KHTTPClient) rawNow() time.Time {
	return time.Now().Add(c.ClockSkewForTest)
}

func (c *Sub16KHTTPClient) now() time.Time {
	return c.rawNow().Add(time.Duration(c.clockOffset.Load()))
}

func (c *Sub16KHTTPClient) maybeSyncClock(dateHdr string) bool {
	if dateHdr == "" {
		return false
	}
	srvTime, err := http.ParseTime(dateHdr)
	if err != nil {
		return false
	}
	diff := srvTime.Sub(c.now())
	if diff > 90*time.Second || diff < -90*time.Second {
		c.clockOffset.Store(int64(srvTime.Sub(c.rawNow())))
		return true
	}
	return false
}

func NewSub16KHTTPClient(serverAddr, decoyHost string, pub *mcrypto.PublicBundle, circular *desync.AutoCircular) *Sub16KHTTPClient {
	if decoyHost == "" {
		decoyHost = "cdn.edge-metrics.net"
	}
	c := &Sub16KHTTPClient{
		ServerAddr:  serverAddr,
		DecoyHost:   decoyHost,
		Pub:         pub,
		CarrierTag:  carrierTagHTTP,
		SplitPoints: []int{2, 18, 42},
		Circular:    circular,
	}
	// Default to strict Sub-16KB evasion mode for Sub16KHTTPClient (can be toggled to adaptive Keep-Alive via SetEvade16KB(false)).
	c.evade16KB.Store(true)
	return c
}

// SetEvade16KB toggles between strict <16KB ephemeral sockets (true) and WAN-optimized HTTP/1.1 Keep-Alive (false).
// Even when started with false, detecting a 16KB stall automatically flips evade16KB back to true!
func (c *Sub16KHTTPClient) SetEvade16KB(v bool) {
	c.evade16KB.Store(v)
}

func (c *Sub16KHTTPClient) IsEvade16KB() bool {
	return c.evade16KB.Load()
}

func (c *Sub16KHTTPClient) usesTLS() bool {
	return c.CustomDial != nil || c.TLSConfig != nil
}

func (c *Sub16KHTTPClient) dial(ctx context.Context, addr string) (net.Conn, error) {
	if c.CustomDial != nil {
		return c.CustomDial(ctx, addr)
	}
	d := &net.Dialer{Timeout: 8 * time.Second}
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if c.TLSConfig == nil {
		return rawConn, nil
	}
	wrapped := &firstWriteSplitConn{
		Conn:        rawConn,
		splitPoints: c.SplitPoints,
	}
	tlsConn := tls.Client(wrapped, c.TLSConfig.Clone())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// CalibrateThreshold runs live directional binary search against the real server using per-chunk idle stall
// detection (so slow mobile links that keep making progress are NEVER mistaken for a DPI blackhole!)
// and retry resilience against transient drops.
func (c *Sub16KHTTPClient) CalibrateThreshold(ctx context.Context) probe.ThresholdResult {
	cfg := probe.DefaultConfig()
	if c.ProbeConfig != nil {
		cfg = *c.ProbeConfig
	}
	if cfg.StallTimeout <= 0 {
		cfg.StallTimeout = 2 * time.Second
	}
	if cfg.MaxTrialTime <= 0 {
		cfg.MaxTrialTime = 15 * time.Second
	}
	res := probe.DiscoverThresholds(ctx, cfg, func(pCtx context.Context, dir string, sizeBytes int) bool {
		return c.runCalibrationTrial(pCtx, dir, sizeBytes, cfg.StallTimeout, cfg.MaxTrialTime)
	})
	if ctx.Err() != nil {
		return res
	}
	c.probeMu.Lock()
	defer c.probeMu.Unlock()
	if res.RecommendKeepAlive {
		c.SetEvade16KB(false)
		c.Sampler = shaper.NewCDNTrafficSampler(0)
		c.SafeUplinkBudget = 0
	} else {
		c.SetEvade16KB(true)
		ceiling := res.SafeDownlinkBudget
		if res.HasUplinkLimit && (ceiling == 0 || res.SafeUplinkBudget < ceiling) {
			ceiling = res.SafeUplinkBudget
		}
		c.Sampler = shaper.NewCDNTrafficSampler(ceiling)
		c.SafeUplinkBudget = res.SafeUplinkBudget
	}
	return res
}

// progressDeadlineConn refreshes the socket read/write deadline on EVERY chunk of actual progress.
// This cleanly separates a slow link (steady bytes trickling in) from a DPI blackhole (0 bytes for > stallTimeout)!
type progressDeadlineConn struct {
	net.Conn
	stallTimeout time.Duration
	hardDeadline time.Time
}

func (p *progressDeadlineConn) nextDeadline() time.Time {
	d := time.Now().Add(p.stallTimeout)
	if d.After(p.hardDeadline) {
		return p.hardDeadline
	}
	return d
}

func (p *progressDeadlineConn) Read(b []byte) (int, error) {
	_ = p.Conn.SetReadDeadline(p.nextDeadline())
	return p.Conn.Read(b)
}

func (p *progressDeadlineConn) Write(b []byte) (int, error) {
	_ = p.Conn.SetWriteDeadline(p.nextDeadline())
	return p.Conn.Write(b)
}

func (c *Sub16KHTTPClient) runCalibrationTrial(ctx context.Context, dir string, sizeBytes int, stallTimeout, maxTrialTime time.Duration) bool {
	srvAddr, decoyHost := c.currentEndpoint()
	rawConn, err := c.dial(ctx, srvAddr)
	if err != nil {
		return false
	}
	defer rawConn.Close()

	conn := &progressDeadlineConn{
		Conn:         rawConn,
		stallTimeout: stallTimeout,
		hardDeadline: time.Now().Add(maxTrialTime),
	}

	token, err := c.Pub.GenerateKnockToken(c.CarrierTag, c.now())
	if err != nil {
		return false
	}
	var zeroSID [mcrypto.SessionIDSize]byte
	ga := base64.RawURLEncoding.EncodeToString(token)
	// Encode target probe size stealthily inside _gid's 2-byte field (in 16-byte units, up to 1MB!) —
	// zero telltale ?cal=1 query params, zero X-Probe-Size headers!
	blocks16 := uint16((sizeBytes + 15) / 16)
	gid := encodeGID(zeroSID, 'b', entropy.ModeBalanced, blocks16)

	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	uri := fmt.Sprintf("%s?v=4&r=%x", randomPick(decoyURIs), rnd)

	var reqBuf bytes.Buffer
	if dir == "down" {
		fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", uri)
		fmt.Fprintf(&reqBuf, "Host: %s\r\n", decoyHost)
		fmt.Fprintf(&reqBuf, "User-Agent: %s\r\n", randomPick(decoyUserAgents))
		reqBuf.WriteString("Accept: application/json, text/plain, */*\r\n")
		fmt.Fprintf(&reqBuf, "Cookie: _ga=%s; _gid=%s\r\n", ga, gid)
		reqBuf.WriteString("Connection: close\r\n\r\n")
	} else {
		// Randomized IND-CPA printable ASCII payload (indistinguishable from normal traffic, never abcdefghij!).
		rawNeeded := (sizeBytes * 3) / 4
		if rawNeeded < 64 {
			rawNeeded = 64
		}
		rawRnd := make([]byte, rawNeeded)
		_, _ = rand.Read(rawRnd)
		payload := entropy.NewCodec(c.Pub.AuthKey()).Encode(entropy.ModeBalanced, rawRnd)
		if len(payload) > sizeBytes {
			payload = payload[:sizeBytes]
		}
		fmt.Fprintf(&reqBuf, "POST %s HTTP/1.1\r\n", uri)
		fmt.Fprintf(&reqBuf, "Host: %s\r\n", decoyHost)
		fmt.Fprintf(&reqBuf, "User-Agent: %s\r\n", randomPick(decoyUserAgents))
		reqBuf.WriteString("Accept: application/json, text/plain, */*\r\n")
		reqBuf.WriteString("Content-Type: application/json\r\n")
		fmt.Fprintf(&reqBuf, "Content-Length: %d\r\n", len(payload))
		fmt.Fprintf(&reqBuf, "Cookie: _ga=%s; _gid=%s\r\n", ga, gid)
		reqBuf.WriteString("Connection: close\r\n\r\n")
		reqBuf.Write(payload)
	}

	// Write in 4KB chunks so slow uplink links refresh the progress deadline smoothly!
	rawReq := reqBuf.Bytes()
	for off := 0; off < len(rawReq); off += 4096 {
		end := off + 4096
		if end > len(rawReq) {
			end = len(rawReq)
		}
		if _, err := conn.Write(rawReq[off:end]); err != nil {
			return false
		}
	}

	method := http.MethodPost
	if dir == "down" {
		method = http.MethodGet
	} else {
		// A successful socket Write need not mean the bytes crossed the link:
		// buffered upload data must drain before any response header can arrive.
		// Scale that response wait with upload size, retaining the hard deadline.
		uplinkDrain := stallTimeout * time.Duration(1+(sizeBytes+16383)/16384)
		if uplinkDrain > maxTrialTime {
			uplinkDrain = maxTrialTime
		}
		conn.stallTimeout = uplinkDrain
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil || resp.StatusCode != 200 {
		return false
	}
	defer resp.Body.Close()

	// Drain response incrementally via progressDeadlineConn so slow downloads succeed while true blackholes time out!
	buf := make([]byte, 4096)
	totalRead := 0
	var tail bytes.Buffer
	for totalRead < 262144 {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			totalRead += n
			if tail.Len() < 128 {
				tail.Write(buf[:n])
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return false
		}
	}
	if dir == "down" {
		return totalRead >= sizeBytes-64
	}
	return bytes.Contains(tail.Bytes(), []byte(`"ok"`))
}

// Handshake establishes a 1-RTT Post-Quantum (X25519 + ML-KEM-768) SCL session.
func (c *Sub16KHTTPClient) Handshake(ctx context.Context) (*session.Session, error) {
	var sid [mcrypto.SessionIDSize]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	meta := []byte(fmt.Sprintf(`{"v":3,"asn":%d}`, c.ClientASN))
	initWire, cState, err := mcrypto.ClientStartHandshake(c.Pub, sid, meta)
	if err != nil {
		return nil, err
	}

	entMode := entropy.ModeBalanced
	if c.Circular != nil {
		entMode = c.Circular.Current().Policy.Entropy
		if entMode == entropy.ModeRaw && !c.usesTLS() {
			entMode = entropy.ModeBalanced
		}
	}
	hsCodec := entropy.NewCodec(c.Pub.AuthKey())
	encodedInit := hsCodec.Encode(entMode, initWire)

	srvAddr, _ := c.currentEndpoint()
	respBody, _, _, statusCode, dateHdr, _, err := c.doSingleRequestFull(ctx, srvAddr, 'h', sid, entMode, 6000, encodedInit)
	if err == nil && statusCode != http.StatusOK && c.maybeSyncClock(dateHdr) {
		// D6: Client clock was skewed > 90s; synced from standard nginx Date header -> retry Handshake automatically!
		respBody, _, _, statusCode, _, _, err = c.doSingleRequestFull(ctx, srvAddr, 'h', sid, entMode, 6000, encodedInit)
	}
	if err != nil {
		return nil, fmt.Errorf("handshake HTTP carrier: %w", err)
	}
	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("handshake rejected (HTTP %d)", statusCode)
	}
	acceptWire, err := hsCodec.Decode(entMode, respBody)
	if err != nil {
		return nil, fmt.Errorf("decode handshake accept: %w", err)
	}
	keys, serverMeta, err := mcrypto.ClientFinishHandshake(cState, acceptWire)
	if err != nil {
		return nil, fmt.Errorf("finish PQ handshake: %w", err)
	}
	pol, pErr := shaper.UnmarshalPolicy(serverMeta)
	if pErr != nil {
		pol = shaper.DefaultAntiTSPU()
	}
	if c.Circular != nil {
		pol = c.Circular.Current().Policy
	}
	sess, err := session.NewSession(sid, keys, true, pol)
	if err == nil {
		sess.UsePullTransport()
	}
	return sess, err
}

// Run pumps bidirectional SCL traffic across carriers until ctx or session closes.
func (c *Sub16KHTTPClient) Run(ctx context.Context, sess *session.Session, workers int) {
	if workers <= 0 {
		workers = 4
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-sess.Closed():
			cancel()
		}
	}()
	var demand pullDemand
	var expired sync.Once
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			c.workerLoop(ctx, sess, workerID, &demand, func() {
				expired.Do(func() {
					cancel()
					if c.OnSessionExpired != nil {
						go c.OnSessionExpired(sess)
					}
				})
			})
		}(i)
	}
	wg.Wait()
}

type persistentConn struct {
	addr       string
	conn       net.Conn
	br         *bufio.Reader
	totalBytes int
	estPackets int
	openedAt   time.Time
}

func (pc *persistentConn) close() {
	if pc != nil && pc.conn != nil {
		_ = pc.conn.Close()
		pc.conn = nil
	}
}

func (c *Sub16KHTTPClient) workerLoop(ctx context.Context, sess *session.Session, workerID int, demand *pullDemand, expired func()) {
	idleBackoff := time.Duration(0)
	var keepConn *persistentConn
	defer func() {
		if keepConn != nil {
			keepConn.close()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-sess.Closed():
			return
		default:
		}

		// ZERO IDLE SPAM: When no streams are active and outbound queue is empty, sleep on event-driven wakeup!
		if !sess.HasActiveStreams() && !sess.HasPendingOutbound() {
			if keepConn != nil {
				keepConn.close()
				keepConn = nil
			}
			sess.WaitActivity(ctx, 30*time.Second)
			idleBackoff = 0
			continue
		}

		pol := sess.Policy()
		entMode := pol.Entropy
		if !c.usesTLS() && entMode == entropy.ModeRaw {
			entMode = entropy.ModeBalanced
		}
		c.probeMu.RLock()
		evade, sampler, safeUplink := c.evade16KB.Load(), c.Sampler, c.SafeUplinkBudget
		c.probeMu.RUnlock()
		var budget int
		if evade {
			if sampler != nil {
				// Use multimodal CDN distribution clamped under the dynamically discovered ISP ceiling!
				budget = sampler.SampleBudget()
				if budget < 2200 {
					budget = 2200
				}
			} else {
				budget = pol.NextCarrierBudget()
				if budget > 13800 {
					budget = 13200
				}
			}
		} else {
			budget = 32768
		}
		if packets := c.MaxPacketsPerConn; packets > 0 && packets < budget/1200 {
			budget = packets * 1200
		}
		expFactor := entropyExpansionFactor(entMode)

		usableWire := budget - httpHeaderEst
		if usableWire < 1400 {
			usableWire = 1400
		}
		maxUpWire := usableWire / 2
		// A directional probe cannot distinguish a per-direction limit from
		// one shared by the request and response. Respect the shared budget
		// whenever a restrictive path is selected.
		if !evade && safeUplink > usableWire {
			maxUpWire = min(safeUplink-httpHeaderEst, 32768)
		}
		if c.MaxPacketsPerConn > 0 {
			maxUpWire = min(maxUpWire, usableWire/2)
		}
		maxRawUp := int(float64(maxUpWire) / expFactor)
		if maxRawUp < 400 {
			maxRawUp = 400
		}

		waitOut := demand.wait(workerID, idleBackoff)
		outBatch, err := sess.PopOutboundBatch(ctx, maxRawUp, waitOut)
		if err != nil {
			return
		}
		busy := demand.active()
		if len(outBatch) == 0 && (!sess.HasActiveStreams() || (workerID > 0 && !busy)) {
			continue
		}

		var reqBody []byte
		reqType := byte('d')
		if len(outBatch) > 0 {
			reqBody = sess.Codec().Encode(entMode, PackBatch(outBatch))
		} else if !busy {
			reqType = 'p'
		}

		maxDownWire := usableWire - len(reqBody)
		if maxDownWire < 600 {
			maxDownWire = 600
		}
		if evade && sampler == nil && maxDownWire > 11800 {
			maxDownWire = 11800
		}
		if maxDownWire > 60000 {
			maxDownWire = 60000
		}

		var respBody []byte
		var hasMore bool
		var wireBytes int
		var holdMs int64
		reqStart := time.Now()
		srvAddr, _ := c.currentEndpoint()
		if evade {
			if keepConn != nil {
				keepConn.close()
				keepConn = nil
			}
			var status int
			respBody, hasMore, wireBytes, status, _, holdMs, err = c.doSingleRequestFull(ctx, srvAddr, reqType, sess.ID, entMode, uint16(maxDownWire), reqBody)
			if err == nil && status != http.StatusOK {
				err = fmt.Errorf("unexpected HTTP status %d", status)
			}
		} else {
			respBody, hasMore, wireBytes, holdMs, keepConn, err = c.doKeepAliveRequest(ctx, keepConn, reqType, sess.ID, entMode, uint16(maxDownWire), reqBody)
		}

		if errors.Is(err, ErrSessionExpired) {
			if keepConn != nil {
				keepConn.close()
				keepConn = nil
			}
			expired()
			return
		}

		if err != nil {
			c.FailedRequests.Add(1)
			if keepConn != nil {
				keepConn.close()
				keepConn = nil
			}
			errKind := desync.ClassifyNetError(err)
			if c.Circular != nil {
				switch errKind {
				case desync.ErrKindReset:
					st := c.Circular.ReportRST()
					sess.UpdatePolicy(st.Policy)
				case desync.ErrKindTimeout:
					c.evade16KB.Store(true)
					st := c.Circular.ReportStall(wireBytes)
					sess.UpdatePolicy(st.Policy)
				}
			}
			demand.pause(ctx)
			continue
		}

		c.SuccessRequests.Add(1)
		// D7: Subtract server-reported long-poll hold time (Server-Timing: app;dur=X) to measure TRUE network RTT!
		netRTT := time.Since(reqStart).Milliseconds() - holdMs
		if netRTT < 1 {
			netRTT = 1
		}
		if reqType != 'p' || holdMs > 0 {
			c.LastRTTMs.Store(netRTT)
		}

		if c.Circular != nil {
			c.Circular.ReportSuccess()
		}
		demand.observe(hasMore)
		idleBackoff = nextPullBackoff(idleBackoff, hasMore || len(outBatch) > 0)

		if len(respBody) > 0 && !bytes.HasPrefix(respBody, []byte(`{"status":`)) {
			packed, decErr := sess.Codec().Decode(entMode, respBody)
			if decErr == nil {
				pkts, uErr := UnpackBatch(packed)
				if uErr == nil {
					for _, pkt := range pkts {
						_ = sess.IngestWirePacket(pkt)
					}
					idleBackoff = 0
				}
			}
		}
	}
}

func (c *Sub16KHTTPClient) recordSocketBytes(totalWire int, newSocket bool) {
	if newSocket {
		c.CarriersOpened.Add(1)
	}
	c.TotalWireBytes.Add(uint64(totalWire))
	for {
		cur := c.MaxBytesPerSocket.Load()
		if uint64(totalWire) <= cur {
			break
		}
		if c.MaxBytesPerSocket.CompareAndSwap(cur, uint64(totalWire)) {
			break
		}
	}
}

func (c *Sub16KHTTPClient) buildHTTPRequest(
	reqType byte,
	sid [mcrypto.SessionIDSize]byte,
	entMode entropy.Mode,
	maxDownWire uint16,
	body []byte,
	keepAlive bool,
) (method string, rawReq []byte, err error) {
	token, err := c.Pub.GenerateKnockToken(c.CarrierTag, c.now())
	if err != nil {
		return "", nil, err
	}
	maskedSID := MaskSessionID(c.Pub.AuthKey(), token, sid)
	ga := base64.RawURLEncoding.EncodeToString(token)
	gid := encodeGID(maskedSID, reqType, entMode, maxDownWire)

	method = "POST"
	if len(body) == 0 && reqType == 'p' {
		method = "GET"
	}
	connHdr := "close"
	if keepAlive {
		connHdr = "keep-alive"
	}
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	uri := fmt.Sprintf("%s?v=4&r=%x", randomPick(decoyURIs), rnd)

	_, decoyHost := c.currentEndpoint()
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "%s %s HTTP/1.1\r\n", method, uri)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", decoyHost)
	fmt.Fprintf(&reqBuf, "User-Agent: %s\r\n", randomPick(decoyUserAgents))
	reqBuf.WriteString("Accept: application/json, text/plain, */*\r\n")
	if len(body) > 0 {
		reqBuf.WriteString("Content-Type: application/json\r\n")
		fmt.Fprintf(&reqBuf, "Content-Length: %d\r\n", len(body))
	}
	fmt.Fprintf(&reqBuf, "Cookie: _ga=%s; _gid=%s\r\n", ga, gid)
	fmt.Fprintf(&reqBuf, "Connection: %s\r\n\r\n", connHdr)
	reqBuf.Write(body)
	return method, reqBuf.Bytes(), nil
}

func (c *Sub16KHTTPClient) doSingleRequest(
	ctx context.Context,
	addr string,
	reqType byte,
	sid [mcrypto.SessionIDSize]byte,
	entMode entropy.Mode,
	maxDownWire uint16,
	body []byte,
) (respBody []byte, hasMore bool, totalWire int, err error) {
	rBody, more, wire, status, _, _, reqErr := c.doSingleRequestFull(ctx, addr, reqType, sid, entMode, maxDownWire, body)
	if reqErr != nil {
		return nil, false, wire, reqErr
	}
	if status != http.StatusOK {
		return rBody, false, wire, fmt.Errorf("unexpected HTTP status %d", status)
	}
	return rBody, more, wire, nil
}

func (c *Sub16KHTTPClient) doSingleRequestFull(
	ctx context.Context,
	addr string,
	reqType byte,
	sid [mcrypto.SessionIDSize]byte,
	entMode entropy.Mode,
	maxDownWire uint16,
	body []byte,
) (respBody []byte, hasMore bool, totalWire int, statusCode int, dateHdr string, holdMs int64, err error) {
	conn, err := c.dial(ctx, addr)
	if err != nil {
		return nil, false, 0, 0, "", 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	method, rawReq, err := c.buildHTTPRequest(reqType, sid, entMode, maxDownWire, body, false)
	if err != nil {
		return nil, false, 0, 0, "", 0, err
	}

	var written int
	if !c.usesTLS() && len(c.SplitPoints) > 0 {
		written, err = desync.WriteSplit(conn, rawReq, c.SplitPoints, 0)
	} else {
		written, err = conn.Write(rawReq)
	}
	if err != nil {
		return nil, false, written, 0, "", 0, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		return nil, false, written, 0, "", 0, err
	}
	defer resp.Body.Close()
	rBody, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, false, written + len(rBody), resp.StatusCode, resp.Header.Get("Date"), 0, err
	}

	totalWire = written + 220 + len(rBody)
	c.recordSocketBytes(totalWire, true)

	etag := resp.Header.Get("ETag")
	holdMs = parseServerTimingDurMs(resp.Header.Get("Server-Timing"))
	if strings.HasPrefix(etag, `"r-`) || bytes.Equal(rBody, []byte(`{"status":"reauth"}`)) {
		return rBody, false, totalWire, resp.StatusCode, resp.Header.Get("Date"), holdMs, ErrSessionExpired
	}
	hasMore = strings.HasPrefix(etag, `"m-`)
	return rBody, hasMore, totalWire, resp.StatusCode, resp.Header.Get("Date"), holdMs, nil
}

func (c *Sub16KHTTPClient) doKeepAliveRequest(
	ctx context.Context,
	pc *persistentConn,
	reqType byte,
	sid [mcrypto.SessionIDSize]byte,
	entMode entropy.Mode,
	maxDownWire uint16,
	body []byte,
) (respBody []byte, hasMore bool, sockBytes int, holdMs int64, nextPC *persistentConn, err error) {
	newSocket := false
	srvAddr, _ := c.currentEndpoint()
	requestPackets := (httpHeaderEst+len(body)+1399)/1400 + (int(maxDownWire)+1399)/1400
	pktCapHit := c.MaxPacketsPerConn > 0 && pc != nil && pc.estPackets+requestPackets > c.MaxPacketsPerConn
	if pc == nil || pc.conn == nil || pc.addr != srvAddr || pc.totalBytes >= keepAliveCap || pktCapHit || time.Since(pc.openedAt) > 45*time.Second {
		if pc != nil {
			pc.close()
		}
		conn, dErr := c.dial(ctx, srvAddr)
		if dErr != nil {
			return nil, false, 0, 0, nil, dErr
		}
		pc = &persistentConn{
			addr:     srvAddr,
			conn:     conn,
			br:       bufio.NewReader(conn),
			openedAt: time.Now(),
		}
		newSocket = true
	}

	// 6s read deadline tolerates real mobile LTE jitter while still detecting 16KB blackhole stalls!
	conn := pc.conn
	_ = conn.SetDeadline(time.Now().Add(6000 * time.Millisecond))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	method, rawReq, err := c.buildHTTPRequest(reqType, sid, entMode, maxDownWire, body, true)
	if err != nil {
		pc.close()
		return nil, false, pc.totalBytes, 0, nil, err
	}
	written, err := pc.conn.Write(rawReq)
	pc.totalBytes += written
	pc.estPackets += (written + 1399) / 1400
	if err != nil {
		tot := pc.totalBytes
		pc.close()
		return nil, false, tot, 0, nil, err
	}

	resp, err := http.ReadResponse(pc.br, &http.Request{Method: method})
	if err != nil {
		tot := pc.totalBytes
		pc.close()
		return nil, false, tot, 0, nil, err
	}
	rBody, rErr := io.ReadAll(io.LimitReader(resp.Body, 65536))
	_ = resp.Body.Close()
	pc.totalBytes += 220 + len(rBody)
	pc.estPackets += (220 + len(rBody) + 1399) / 1400
	if rErr != nil {
		tot := pc.totalBytes
		pc.close()
		return nil, false, tot, 0, nil, rErr
	}

	c.recordSocketBytes(pc.totalBytes, newSocket)
	etag := resp.Header.Get("ETag")
	holdMs = parseServerTimingDurMs(resp.Header.Get("Server-Timing"))
	if strings.HasPrefix(etag, `"r-`) || bytes.Equal(rBody, []byte(`{"status":"reauth"}`)) {
		tot := pc.totalBytes
		pc.close()
		return rBody, false, tot, holdMs, nil, ErrSessionExpired
	}
	if resp.StatusCode != http.StatusOK {
		tot := pc.totalBytes
		pc.close()
		return nil, false, tot, holdMs, nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if resp.Close {
		tot := pc.totalBytes
		pc.close()
		pc = nil
		return rBody, strings.HasPrefix(etag, `"m-`), tot, holdMs, nil, nil
	}
	return rBody, strings.HasPrefix(etag, `"m-`), pc.totalBytes, holdMs, pc, nil
}

// firstWriteSplitConn splits the first outgoing write (e.g. TLS ClientHello) at Zapret-like offsets.
type firstWriteSplitConn struct {
	net.Conn
	splitPoints []int
	didFirst    atomic.Bool
}

func (f *firstWriteSplitConn) Write(b []byte) (int, error) {
	if !f.didFirst.Swap(true) && len(f.splitPoints) > 0 {
		return desync.WriteSplit(f.Conn, b, f.splitPoints, 0)
	}
	return f.Conn.Write(b)
}
