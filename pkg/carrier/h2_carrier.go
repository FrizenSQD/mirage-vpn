package carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

const carrierTagH2 = "h2-utls"

// H2Server provides an HTTP/2 (h2) CDN-compatible server carrier (XHTTP + XMUX spirit).
// Compatible with standard HTTP/2 reverse proxies (Nginx/Caddy/Cloudflare) while serving
// authentic nginx-like responses (200/404/405) to unauthorized probes and notifying ProbeSentinel.
type H2Server struct {
	Store    *SessionStore
	Sentinel *sentinel.ProbeSentinel
	TLSConfig *tls.Config

	RequestsHandled atomic.Uint64
	ProbesBlocked   atomic.Uint64
}

func NewH2Server(store *SessionStore, cert tls.Certificate, ps *sentinel.ProbeSentinel) *H2Server {
	return &H2Server{
		Store:    store,
		Sentinel: ps,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		},
	}
}

func (s *H2Server) Serve(ctx context.Context, rawLn net.Listener) error {
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)

	srv := &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		TLSConfig:         s.TLSConfig,
		Protocols:         &protos,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	tlsLn := tls.NewListener(rawLn, s.TLSConfig)
	err := srv.Serve(tlsLn)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *H2Server) serveDecoyHTTP(w http.ResponseWriter, r *http.Request, probeKind sentinel.ProbeKind) {
	s.ProbesBlocked.Add(1)
	if s.Sentinel != nil && probeKind != "" {
		s.Sentinel.RecordProbe(r.RemoteAddr, probeKind, time.Now())
	}
	w.Header().Set("Server", "nginx/1.26.2")
	w.Header().Set("Content-Type", "text/html")
	switch {
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("<html><head><title>405 Not Allowed</title></head><body><center><h1>405 Not Allowed</h1></center><hr><center>nginx/1.26.2</center></body></html>"))
	case r.URL.Path == "/" || r.URL.Path == "/index.html":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.26.2</center></body></html>"))
	}
}

func (s *H2Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	gaCookie, err1 := r.Cookie("_ga")
	gidCookie, err2 := r.Cookie("_gid")
	if err1 != nil || err2 != nil {
		s.serveDecoyHTTP(w, r, "")
		return
	}
	token, err := base64.RawURLEncoding.DecodeString(gaCookie.Value)
	if err != nil {
		s.serveDecoyHTTP(w, r, sentinel.ProbeForgedCookie)
		return
	}
	auth := s.Store.VerifyStealthAccess(carrierTagH2, token, time.Now())
	if !auth.Allowed {
		kind := sentinel.ProbeForgedCookie
		if auth.IsReplay {
			kind = sentinel.ProbeReplayAttack
		} else if auth.Revoked {
			kind = sentinel.ProbeRevokedUser
		}
		s.serveDecoyHTTP(w, r, kind)
		return
	}
	maskedSID, reqType, entMode, maxDownWire, err := decodeGID(gidCookie.Value)
	if err != nil {
		s.serveDecoyHTTP(w, r, sentinel.ProbeForgedCookie)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 131072))
	_ = r.Body.Close()
	if err != nil {
		return
	}
	s.RequestsHandled.Add(1)

	w.Header().Set("Server", "nginx/1.26.2")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	switch reqType {
	case 'h':
		hsCodec := entropy.NewCodec(s.Store.Identity.PSK)
		initWire, decErr := hsCodec.Decode(entMode, body)
		if decErr != nil {
			s.serveDecoyHTTP(w, r, sentinel.ProbeForgedCookie)
			return
		}
		polBytes, _ := s.Store.DefaultPolicy.Marshal()
		acceptWire, keys, sid, clientMeta, hsErr := mcrypto.ServerProcessHandshake(s.Store.Identity, initWire, polBytes)
		if hsErr != nil {
			s.serveDecoyHTTP(w, r, sentinel.ProbeForgedCookie)
			return
		}
		sess, sErr := session.NewSession(sid, keys, false, s.Store.DefaultPolicy)
		if sErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		s.Store.PutForUser(sess, auth.UserID, auth.HasUser, clientMeta)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(hsCodec.Encode(entMode, acceptWire))

	case 'd', 'p':
		sid := MaskSessionID(s.Store.Identity.PSK, token, maskedSID)
		if !s.Store.OwnsSession(sid, auth) {
			s.serveDecoyHTTP(w, r, sentinel.ProbeRevokedUser)
			return
		}
		sess := s.Store.Get(sid)
		if sess == nil {
			s.serveDecoyHTTP(w, r, sentinel.ProbeForgedCookie)
			return
		}
		sess.Touch()
		if len(body) > 0 {
			if packed, decErr := sess.Codec().Decode(entMode, body); decErr == nil {
				if pkts, uErr := UnpackBatch(packed); uErr == nil {
					for _, pkt := range pkts {
						_ = sess.IngestWirePacket(pkt)
					}
				}
			}
		}
		maxDown := int(maxDownWire)
		if maxDown < 1024 {
			maxDown = 16384
		}
		waitDur := 25 * time.Millisecond
		if reqType == 'p' {
			waitDur = 500 * time.Millisecond
		}
		batch, _ := sess.PopOutboundBatch(r.Context(), maxDown, waitDur)
		var respBody []byte
		if len(batch) > 0 {
			respBody = sess.Codec().Encode(entMode, PackBatch(batch))
		} else {
			respBody = []byte(`{"status":"idle"}`)
		}
		etagPfx := "e"
		if sess.HasPendingOutbound() {
			etagPfx = "m"
		}
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		w.Header().Set("ETag", fmt.Sprintf(`"%s-%x"`, etagPfx, rnd))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBody)

	default:
		s.serveDecoyHTTP(w, r, sentinel.ProbeForgedCookie)
	}
}

// H2Client multiplexes MIRAGE SCL exchanges over HTTP/2 (h2) with browser uTLS fingerprints
// and BOTH request-count AND byte-budget connection rotation (MaxReuseRequests + MaxBytesPerConn).
//
// Honest note on H2 fingerprinting: while TLS uses browser uTLS (Chrome/Firefox/iOS), the HTTP/2
// framing layer comes from golang.org/x/net/http2 (whose SETTINGS/header order differs from real Chrome).
// For strict H2-fingerprint resistance, place a real CDN (e.g. Cloudflare) or nginx in front of the server.
type H2Client struct {
	ServerAddr       string
	Sharder          *shaper.DomainSharder
	Fingerprint      string
	InsecureSkip     bool
	Pub              *mcrypto.PublicBundle
	ClientASN        uint32
	MaxReuseRequests uint64 // Rotate H2 connection every N requests
	MaxBytesPerConn  int64  // Byte budget per H2 connection (e.g. 12500 on 16KB-capped ISPs; 0 = unlimited!)

	mu              sync.Mutex
	httpClient      *http.Client
	reqOnPool       uint64
	bytesOnPool     int64
	PoolRotates     atomic.Uint64
	H2Requests      atomic.Uint64
	SuccessRequests atomic.Uint64
	FailedRequests  atomic.Uint64
	LastRTTMs       atomic.Int64
}

// SwitchEndpoint hot-swaps the target server address and sharded hostnames for proactive migration.
func (c *H2Client) SwitchEndpoint(newAddr string, newHosts []string) {
	c.mu.Lock()
	if newAddr != "" {
		c.ServerAddr = newAddr
	}
	if len(newHosts) > 0 {
		c.Sharder = shaper.NewDomainSharder(newHosts, newHosts[0])
	}
	if oldTr, ok := c.httpClient.Transport.(*http2.Transport); ok {
		oldTr.CloseIdleConnections()
	}
	c.httpClient = c.newHTTP2Client()
	c.reqOnPool = 0
	c.bytesOnPool = 0
	c.PoolRotates.Add(1)
	c.mu.Unlock()
}

func NewH2Client(serverAddr string, decoyHosts []string, fingerprint string, insecureSkip bool, pub *mcrypto.PublicBundle) *H2Client {
	c := &H2Client{
		ServerAddr:       serverAddr,
		Sharder:          shaper.NewDomainSharder(decoyHosts, "cdn.edge-metrics.net"),
		Fingerprint:      fingerprint,
		InsecureSkip:     insecureSkip,
		Pub:              pub,
		MaxReuseRequests: 48, // Realistic browser H2 connection rotation cadence
	}
	c.httpClient = c.newHTTP2Client()
	return c
}

func (c *H2Client) newHTTP2Client() *http.Client {
	helloID := ParseUTLSFingerprint(c.Fingerprint)
	targetAddr := c.ServerAddr
	sharder := c.Sharder
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second}
			raw, err := d.DialContext(ctx, network, targetAddr)
			if err != nil {
				return nil, err
			}
			sni := sharder.Pick()
			uConn := utls.UClient(raw, &utls.Config{
				ServerName:         sni,
				InsecureSkipVerify: c.InsecureSkip,
			}, helloID)
			if err := uConn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return uConn, nil
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
	}
}

func (c *H2Client) pickHost() string {
	c.mu.Lock()
	sh := c.Sharder
	c.mu.Unlock()
	return sh.Pick()
}

func (c *H2Client) getClient(estBytes int64) *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqOnPool++
	needRotate := (c.MaxReuseRequests > 0 && c.reqOnPool > c.MaxReuseRequests) ||
		(c.MaxBytesPerConn > 0 && c.bytesOnPool+estBytes > c.MaxBytesPerConn && c.bytesOnPool > 0)
	if needRotate {
		if oldTr, ok := c.httpClient.Transport.(*http2.Transport); ok {
			oldTr.CloseIdleConnections()
		}
		c.httpClient = c.newHTTP2Client()
		c.reqOnPool = 1
		c.bytesOnPool = 0
		c.PoolRotates.Add(1)
	}
	return c.httpClient
}

func (c *H2Client) addPoolBytes(n int64) {
	c.mu.Lock()
	c.bytesOnPool += n
	c.mu.Unlock()
}

func (c *H2Client) doH2Request(ctx context.Context, reqType byte, sid [mcrypto.SessionIDSize]byte, entMode entropy.Mode, maxDown uint16, body []byte) ([]byte, bool, string, error) {
	token, err := c.Pub.GenerateKnockToken(carrierTagH2, time.Now())
	if err != nil {
		return nil, false, "", err
	}
	maskedSID := MaskSessionID(c.Pub.PSK, token, sid)
	ga := base64.RawURLEncoding.EncodeToString(token)
	gid := encodeGID(maskedSID, reqType, entMode, maxDown)

	method := http.MethodPost
	if len(body) == 0 && reqType == 'p' {
		method = http.MethodGet
	}
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	host := c.pickHost()
	urlStr := fmt.Sprintf("https://%s%s?v=4&r=%x", host, randomPick(decoyURIs), rnd)

	req, err := http.NewRequestWithContext(ctx, method, urlStr, bytes.NewReader(body))
	if err != nil {
		return nil, false, "", err
	}
	req.Host = host
	req.Header.Set("User-Agent", randomPick(decoyUserAgents))
	req.Header.Set("Accept", "application/json, text/plain, */*")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Cookie", fmt.Sprintf("_ga=%s; _gid=%s", ga, gid))

	reqStart := time.Now()
	resp, err := c.getClient(int64(len(body)) + int64(maxDown)/2 + 512).Do(req)
	if err != nil {
		c.FailedRequests.Add(1)
		return nil, false, "", err
	}
	defer resp.Body.Close()
	rBody, err := io.ReadAll(io.LimitReader(resp.Body, 131072))
	if err != nil {
		c.FailedRequests.Add(1)
		return nil, false, resp.Proto, err
	}
	c.addPoolBytes(int64(len(body)) + int64(len(rBody)) + 400)
	c.H2Requests.Add(1)
	c.SuccessRequests.Add(1)
	rtt := time.Since(reqStart).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}
	c.LastRTTMs.Store(rtt)
	hasMore := strings.HasPrefix(resp.Header.Get("ETag"), `"m-`)
	return rBody, hasMore, resp.Proto, nil
}

func (c *H2Client) Handshake(ctx context.Context) (*session.Session, string, error) {
	var sid [mcrypto.SessionIDSize]byte
	_, _ = rand.Read(sid[:])
	meta := []byte(fmt.Sprintf(`{"v":3,"asn":%d}`, c.ClientASN))
	initWire, cState, err := mcrypto.ClientStartHandshake(c.Pub, sid, meta)
	if err != nil {
		return nil, "", err
	}
	hsCodec := entropy.NewCodec(c.Pub.PSK)
	respBody, _, proto, err := c.doH2Request(ctx, 'h', sid, entropy.ModeBalanced, 8192, hsCodec.Encode(entropy.ModeBalanced, initWire))
	if err != nil {
		return nil, proto, err
	}
	acceptWire, err := hsCodec.Decode(entropy.ModeBalanced, respBody)
	if err != nil {
		return nil, proto, err
	}
	keys, serverMeta, err := mcrypto.ClientFinishHandshake(cState, acceptWire)
	if err != nil {
		return nil, proto, err
	}
	pol, pErr := shaper.UnmarshalPolicy(serverMeta)
	if pErr != nil {
		pol = shaper.HighThroughputTLS()
	}
	sess, err := session.NewSession(sid, keys, true, pol)
	return sess, proto, err
}

func (c *H2Client) Run(ctx context.Context, sess *session.Session, concurrency int) {
	if concurrency <= 0 {
		concurrency = 4
	}
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			moreHint := false
			for {
				select {
				case <-ctx.Done():
					return
				case <-sess.Closed():
					return
				default:
				}
				if !sess.HasActiveStreams() && !sess.HasPendingOutbound() && !moreHint {
					if !sess.WaitActivity(ctx, 30*time.Second) {
						continue
					}
				}
				maxBatch := 16384
				maxDown := uint16(24000)
				if c.MaxBytesPerConn > 0 && c.MaxBytesPerConn < 24000 {
					half := int(c.MaxBytesPerConn / 2)
					if half < 1500 {
						half = 1500
					}
					maxBatch = half - 500
					if maxBatch < 512 {
						maxBatch = 512
					}
					maxDown = uint16(half)
				}
				batch, err := sess.PopOutboundBatch(ctx, maxBatch, 15*time.Millisecond)
				if err != nil {
					return
				}
				if len(batch) == 0 && id > 0 && !moreHint {
					continue
				}
				if len(batch) == 0 && !sess.HasActiveStreams() {
					continue
				}
				reqType := byte('d')
				var reqBody []byte
				if len(batch) > 0 {
					reqBody = sess.Codec().Encode(entropy.ModeRaw, PackBatch(batch))
				} else {
					reqType = 'p'
				}
				respBody, hasMore, _, rErr := c.doH2Request(ctx, reqType, sess.ID, entropy.ModeRaw, maxDown, reqBody)
				if rErr != nil {
					moreHint = false
					time.Sleep(40 * time.Millisecond)
					continue
				}
				moreHint = hasMore
				if len(respBody) > 0 && !bytes.HasPrefix(respBody, []byte(`{"status":`)) {
					if packed, decErr := sess.Codec().Decode(entropy.ModeRaw, respBody); decErr == nil {
						if pkts, uErr := UnpackBatch(packed); uErr == nil {
							for _, pkt := range pkts {
								_ = sess.IngestWirePacket(pkt)
							}
						}
					}
				}
			}
		}(i)
	}
	wg.Wait()
}
