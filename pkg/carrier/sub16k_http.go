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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

const (
	carrierTagHTTP = "sub16k-http"
	httpHeaderEst  = 820 // conservative budget allowance for request+response HTTP headers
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

func entropyExpansionFactor(m entropy.Mode) float64 {
	switch m {
	case entropy.ModeASCIIPrintable:
		return 2.35
	case entropy.ModeJSONMimic:
		return 1.55
	case entropy.ModeBalanced:
		return 1.38
	default:
		return 1.02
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

// Sub16KHTTPServer accepts ephemeral Sub-16KB HTTP/HTTPS carriers and transparently redirects
// any unauthorized or active-probing connections through SilentMirror.
type Sub16KHTTPServer struct {
	Store       *SessionStore
	DecoyAddr   string
	CarrierTag  string
	TLSConfig   *tls.Config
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

// Serve accepts incoming connections on ln until ctx is cancelled or ln is closed.
func (s *Sub16KHTTPServer) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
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
	if n > 0 {
		t.buf.Write(p[:n])
	}
	return n, err
}

func (s *Sub16KHTTPServer) handleConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var captured bytes.Buffer
	br := bufio.NewReaderSize(&teeReader{r: conn, buf: &captured}, 4096)

	req, err := http.ReadRequest(br)
	if err != nil {
		// Non-HTTP probe (e.g. nmap/raw scanner) -> SilentMirror!
		s.ActiveProbesBlocked.Add(1)
		SilentMirror(conn, captured.Bytes(), s.DecoyAddr)
		return
	}

	gaCookie, err1 := req.Cookie("_ga")
	gidCookie, err2 := req.Cookie("_gid")
	if err1 != nil || err2 != nil {
		s.ActiveProbesBlocked.Add(1)
		SilentMirror(conn, captured.Bytes(), s.DecoyAddr)
		return
	}

	token, err := base64.RawURLEncoding.DecodeString(gaCookie.Value)
	if err != nil || !mcrypto.VerifyStealthToken(s.Store.Identity.PSK, s.CarrierTag, token, time.Now(), s.Store.ReplayCache) {
		// Invalid or replayed StealthToken -> SilentMirror (zero VPN oracle leakage!).
		s.ActiveProbesBlocked.Add(1)
		SilentMirror(conn, captured.Bytes(), s.DecoyAddr)
		return
	}

	maskedSID, reqType, entMode, maxDownWire, err := decodeGID(gidCookie.Value)
	if err != nil {
		s.ActiveProbesBlocked.Add(1)
		SilentMirror(conn, captured.Bytes(), s.DecoyAddr)
		return
	}

	body, err := io.ReadAll(io.LimitReader(req.Body, 32768))
	_ = req.Body.Close()
	if err != nil {
		_ = conn.Close()
		return
	}
	defer conn.Close()
	s.RequestsHandled.Add(1)

	switch reqType {
	case 'h': // 1-RTT PQ Hybrid Handshake
		hsCodec := entropy.NewCodec(s.Store.Identity.PSK)
		initWire, decErr := hsCodec.Decode(entMode, body)
		if decErr != nil {
			s.ActiveProbesBlocked.Add(1)
			SilentMirror(conn, captured.Bytes(), s.DecoyAddr)
			return
		}
		polBytes, _ := s.Store.DefaultPolicy.Marshal()
		acceptWire, keys, sid, _, hsErr := mcrypto.ServerProcessHandshake(s.Store.Identity, initWire, polBytes)
		if hsErr != nil {
			s.ActiveProbesBlocked.Add(1)
			SilentMirror(conn, captured.Bytes(), s.DecoyAddr)
			return
		}
		sess, sErr := session.NewSession(sid, keys, false, s.Store.DefaultPolicy)
		if sErr != nil {
			return
		}
		s.Store.Put(sess)

		respBody := hsCodec.Encode(entMode, acceptWire)
		s.writeHTTP200(conn, respBody, false)

	case 'd', 'u', 'p': // Duplex / Uplink-only / Downlink-poll
		sid := MaskSessionID(s.Store.Identity.PSK, token, maskedSID)
		sess := s.Store.Get(sid)
		if sess == nil {
			s.ActiveProbesBlocked.Add(1)
			SilentMirror(conn, captured.Bytes(), s.DecoyAddr)
			return
		}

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
			// Uplink-only (Asymmetric XHTTP mode): return tiny JSON ack and close immediately.
			s.writeHTTP200(conn, []byte(`{"status":"ok"}`), false)
			return
		}

		// Calculate safe raw downlink size so encoded HTTP response keeps total TCP bytes strictly < 16KB!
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
		if reqType == 'p' || len(body) == 0 {
			waitDur = 140 * time.Millisecond
		}
		batch, _ := sess.PopOutboundBatch(ctx, maxRawDown, waitDur)
		var respBody []byte
		if len(batch) > 0 {
			respBody = sess.Codec().Encode(entMode, PackBatch(batch))
		} else {
			respBody = []byte(`{"status":"idle"}`)
		}
		s.writeHTTP200(conn, respBody, sess.HasPendingOutbound())

	default:
		s.ActiveProbesBlocked.Add(1)
		SilentMirror(conn, captured.Bytes(), s.DecoyAddr)
	}
}

func (s *Sub16KHTTPServer) writeHTTP200(conn net.Conn, body []byte, hasMore bool) {
	etagPrefix := "e"
	if hasMore {
		etagPrefix = "m"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nServer: nginx/1.26.2\r\nDate: %s\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-store\r\nETag: \"%s-%x\"\r\nConnection: close\r\n\r\n",
		time.Now().UTC().Format(time.RFC1123),
		len(body),
		etagPrefix,
		rnd,
	)
	_, _ = conn.Write([]byte(resp))
	if len(body) > 0 {
		_, _ = conn.Write(body)
	}
}

// Sub16KHTTPClient drives an SCL session across a pool of short-lived <16KB HTTP/HTTPS TCP sockets.
type Sub16KHTTPClient struct {
	ServerAddr  string
	DecoyHost   string
	Pub         *mcrypto.PublicBundle
	TLSConfig   *tls.Config // nil = plain HTTP/TCP; non-nil = TLS-Mimic over HTTPS
	CarrierTag  string
	SplitPoints []int
	Circular    *desync.AutoCircular

	// Telemetry counters for proof and observability.
	CarriersOpened    atomic.Uint64
	MaxBytesPerSocket atomic.Uint64
	TotalWireBytes    atomic.Uint64
}

func NewSub16KHTTPClient(serverAddr, decoyHost string, pub *mcrypto.PublicBundle, circular *desync.AutoCircular) *Sub16KHTTPClient {
	if decoyHost == "" {
		decoyHost = "cdn.edge-metrics.net"
	}
	return &Sub16KHTTPClient{
		ServerAddr:  serverAddr,
		DecoyHost:   decoyHost,
		Pub:         pub,
		CarrierTag:  carrierTagHTTP,
		SplitPoints: []int{2, 18, 42},
		Circular:    circular,
	}
}

func (c *Sub16KHTTPClient) dial(ctx context.Context, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if c.TLSConfig == nil {
		return rawConn, nil
	}
	// Wrap raw TCP socket with cooperative first-write splitter before TLS ClientHello!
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

// Handshake establishes a 1-RTT Post-Quantum (X25519 + ML-KEM-768) SCL session over a single <16KB HTTP carrier.
func (c *Sub16KHTTPClient) Handshake(ctx context.Context) (*session.Session, error) {
	var sid [mcrypto.SessionIDSize]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	initWire, cState, err := mcrypto.ClientStartHandshake(c.Pub, sid, []byte("mirage-v1"))
	if err != nil {
		return nil, err
	}

	entMode := entropy.ModeBalanced
	if c.Circular != nil {
		entMode = c.Circular.Current().Policy.Entropy
		if entMode == entropy.ModeRaw && c.TLSConfig == nil {
			entMode = entropy.ModeBalanced
		}
	}
	hsCodec := entropy.NewCodec(c.Pub.PSK)
	encodedInit := hsCodec.Encode(entMode, initWire)

	respBody, _, _, err := c.doSingleRequest(ctx, c.ServerAddr, 'h', sid, entMode, 6000, encodedInit)
	if err != nil {
		return nil, fmt.Errorf("handshake HTTP carrier: %w", err)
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
	return session.NewSession(sid, keys, true, pol)
}

// Run pumps bidirectional SCL traffic across ephemeral Sub-16KB carriers until ctx or session closes.
func (c *Sub16KHTTPClient) Run(ctx context.Context, sess *session.Session, workers int) {
	if workers <= 0 {
		workers = 4
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			c.workerLoop(ctx, sess, workerID)
		}(i)
	}
	wg.Wait()
}

func (c *Sub16KHTTPClient) workerLoop(ctx context.Context, sess *session.Session, workerID int) {
	moreHint := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-sess.Closed():
			return
		default:
		}

		pol := sess.Policy()
		entMode := pol.Entropy
		if c.TLSConfig == nil && entMode == entropy.ModeRaw {
			entMode = entropy.ModeBalanced
		}
		budget := pol.NextCarrierBudget()
		if budget > 14200 {
			budget = 13200
		}
		expFactor := entropyExpansionFactor(entMode)

		// Split the <16KB budget between uplink and downlink so (req + resp) NEVER reaches 16,384 bytes!
		usableWire := budget - httpHeaderEst
		if usableWire < 1600 {
			usableWire = 1600
		}
		maxUpWire := usableWire / 2
		maxRawUp := int(float64(maxUpWire) / expFactor)
		if maxRawUp < 400 {
			maxRawUp = 400
		}

		// Worker 0 acts as active poller even when idle; workers 1..N wake up on outbound data or moreHint.
		waitOut := 12 * time.Millisecond
		if workerID > 0 && !moreHint {
			waitOut = 80 * time.Millisecond
		}
		outBatch, err := sess.PopOutboundBatch(ctx, maxRawUp, waitOut)
		if err != nil {
			return
		}
		if len(outBatch) == 0 && workerID > 0 && !moreHint {
			continue
		}

		var reqBody []byte
		reqType := byte('d')
		if len(outBatch) > 0 {
			reqBody = sess.Codec().Encode(entMode, PackBatch(outBatch))
		} else {
			reqType = 'p'
		}

		// Remaining wire budget strictly bounds server downlink bytes on this socket.
		maxDownWire := usableWire - len(reqBody)
		if maxDownWire < 600 {
			maxDownWire = 600
		}
		if maxDownWire > 12000 {
			maxDownWire = 12000
		}

		respBody, hasMore, wireBytes, err := c.doSingleRequest(ctx, c.ServerAddr, reqType, sess.ID, entMode, uint16(maxDownWire), reqBody)
		if err != nil {
			if c.Circular != nil {
				if strings.Contains(err.Error(), "reset") || strings.Contains(err.Error(), "EOF") {
					st := c.Circular.ReportRST()
					sess.UpdatePolicy(st.Policy)
				} else if strings.Contains(err.Error(), "timeout") {
					st := c.Circular.ReportStall(wireBytes)
					sess.UpdatePolicy(st.Policy)
				}
			}
			time.Sleep(40 * time.Millisecond)
			moreHint = false
			continue
		}

		if c.Circular != nil {
			c.Circular.ReportSuccess()
		}
		moreHint = hasMore

		if len(respBody) > 0 && !bytes.HasPrefix(respBody, []byte(`{"status":`)) {
			packed, decErr := sess.Codec().Decode(entMode, respBody)
			if decErr == nil {
				pkts, uErr := UnpackBatch(packed)
				if uErr == nil {
					for _, pkt := range pkts {
						_ = sess.IngestWirePacket(pkt)
					}
				}
			}
		}
	}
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
	conn, err := c.dial(ctx, addr)
	if err != nil {
		return nil, false, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	token, err := mcrypto.GenerateStealthToken(c.Pub.PSK, c.CarrierTag, time.Now())
	if err != nil {
		return nil, false, 0, err
	}
	maskedSID := MaskSessionID(c.Pub.PSK, token[:], sid)
	ga := base64.RawURLEncoding.EncodeToString(token[:])
	gid := encodeGID(maskedSID, reqType, entMode, maxDownWire)

	method := "POST"
	if len(body) == 0 && reqType == 'p' {
		method = "GET"
	}
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	uri := fmt.Sprintf("%s?v=4&r=%x", randomPick(decoyURIs), rnd)

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "%s %s HTTP/1.1\r\n", method, uri)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", c.DecoyHost)
	fmt.Fprintf(&reqBuf, "User-Agent: %s\r\n", randomPick(decoyUserAgents))
	reqBuf.WriteString("Accept: application/json, text/plain, */*\r\n")
	if len(body) > 0 {
		reqBuf.WriteString("Content-Type: application/json\r\n")
		fmt.Fprintf(&reqBuf, "Content-Length: %d\r\n", len(body))
	}
	fmt.Fprintf(&reqBuf, "Cookie: _ga=%s; _gid=%s\r\n", ga, gid)
	reqBuf.WriteString("Connection: close\r\n\r\n")
	reqBuf.Write(body)

	rawReq := reqBuf.Bytes()
	var written int
	if c.TLSConfig == nil && len(c.SplitPoints) > 0 {
		written, err = desync.WriteSplit(conn, rawReq, c.SplitPoints, 0)
	} else {
		written, err = conn.Write(rawReq)
	}
	if err != nil {
		return nil, false, written, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		return nil, false, written, err
	}
	defer resp.Body.Close()
	rBody, err := io.ReadAll(io.LimitReader(resp.Body, 32768))
	if err != nil {
		return nil, false, written + len(rBody), err
	}

	// Track exact wire volume per socket (request + response headers + response body).
	estRespHdr := 220
	totalWire = written + estRespHdr + len(rBody)
	c.CarriersOpened.Add(1)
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

	etag := resp.Header.Get("ETag")
	hasMore = strings.HasPrefix(etag, `"m-`)
	return rBody, hasMore, totalWire, nil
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
