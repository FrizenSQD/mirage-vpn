package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
	"github.com/mirage-vpn/mirage/pkg/telemetry"
)

// ServerConfig configures a hardened multi-carrier MIRAGE v3 server daemon.
type ServerConfig struct {
	Identity              mcrypto.IdentityConfig `json:"identity"`
	Users                 []mcrypto.UserConfig   `json:"users,omitempty"`      // Multi-user registry with instant revocation
	UsersFile             string                 `json:"users_file,omitempty"` // Optional dedicated JSON file for persistent Admin API add/revoke
	ConfigPath            string                 `json:"-"`                    // Automatically set by CLI (-c) to persist Admin API changes to server.json
	HTTPListen            string                 `json:"http_listen"`
	TLSListen             string                 `json:"tls_listen"`
	H2Listen              string                 `json:"h2_listen,omitempty"` // HTTP/2 CDN-compatible listener
	UDPListen             string                 `json:"udp_listen"`
	AdminListen           string                 `json:"admin_listen,omitempty"` // Loopback-only runtime Admin API (e.g. "127.0.0.1:9090")
	AdminToken            string                 `json:"admin_token,omitempty"`  // Bearer token (>=16 chars) for Admin API
	DecoyAddr             string                 `json:"decoy_addr"`
	SNIHost               string                 `json:"sni_host"`
	TLSCertFile           string                 `json:"tls_cert_file"`
	TLSKeyFile            string                 `json:"tls_key_file"`
	ServerBanner          string                 `json:"server_banner,omitempty"` // HTTP Server header shown to probes; mirror the real nginx on this IP (default "nginx")
	AllowSelfSigned       bool                   `json:"allow_self_signed"`
	AllowPrivateTargets   bool                   `json:"allow_private_targets"`
	SessionIdleTimeoutSec int                    `json:"session_idle_timeout_sec"`
	MaxSessions           int                    `json:"max_sessions"`
	BackupEndpoints       []string               `json:"backup_endpoints,omitempty"` // For ProbeSentinel proactive migration
	BackupDomains         []string               `json:"backup_domains,omitempty"`
	PolicyPreset          string                 `json:"policy_preset"`
}

// Server orchestrates all incoming carriers, ProbeSentinel early warning, ASNOracle, and SSRF-safe egress.
type Server struct {
	Config     ServerConfig
	DialPolicy DialPolicy
	Store      *carrier.SessionStore
	Sentinel   *sentinel.ProbeSentinel
	ASNOracle  *telemetry.ASNOracle
	HTTP       *carrier.Sub16KHTTPServer
	TLS        *carrier.TLSMimicServer
	H2         *carrier.H2Server
	UDP        *carrier.UDPCPSServer
	Logger     *log.Logger

	persistMu sync.Mutex
	udpSem    chan struct{}
}

func selectPolicy(preset string) shaper.MorphPolicy {
	switch preset {
	case "aggressive":
		return shaper.AggressiveSub16KB()
	case "low-entropy":
		return shaper.LowEntropyStealth()
	case "tls":
		return shaper.HighThroughputTLS()
	default:
		return shaper.DefaultAntiTSPU()
	}
}

func NewServer(cfg ServerConfig, logger *log.Logger) (*Server, error) {
	id, err := mcrypto.ParseServerIdentity(cfg.Identity)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	idleTimeout := carrier.DefaultSessionIdleTimeout
	if cfg.SessionIdleTimeoutSec > 0 {
		idleTimeout = time.Duration(cfg.SessionIdleTimeoutSec) * time.Second
	}
	maxSess := carrier.DefaultMaxSessions
	if cfg.MaxSessions > 0 {
		maxSess = cfg.MaxSessions
	}

	pol := selectPolicy(cfg.PolicyPreset)
	dp := DefaultDialPolicy()
	dp.AllowPrivateAndLoopback = cfg.AllowPrivateTargets

	srv := &Server{
		Config:     cfg,
		DialPolicy: dp,
		ASNOracle:  telemetry.NewASNOracle(2), // Quorum=2 + 1 vote/reporter anti-poisoning!
		Logger:     logger,
		udpSem:     make(chan struct{}, 256), // Bounds concurrent outbound UDP goroutines (D2 DoS defense)
	}
	srv.Store = carrier.NewSessionStoreWithLimits(id, pol, idleTimeout, maxSess, func(sess *session.Session) {
		srv.handleSession(context.Background(), sess)
	})
	srv.Store.OnNewSessionWithMeta = func(sess *session.Session, clientMeta []byte, reporterID string, authenticatedUser bool) {
		srv.attachASNHandlers(sess, clientMeta, reporterID, authenticatedUser)
	}
	if len(cfg.Users) > 0 {
		if err := srv.Store.Users.LoadUsers(cfg.Users); err != nil {
			return nil, fmt.Errorf("load users: %w", err)
		}
	}
	if cfg.UsersFile != "" {
		if raw, err := os.ReadFile(cfg.UsersFile); err == nil && len(raw) > 0 {
			var persisted []mcrypto.UserConfig
			if jErr := json.Unmarshal(raw, &persisted); jErr != nil {
				return nil, fmt.Errorf("parse users_file %s: %w", cfg.UsersFile, jErr)
			}
			if err := srv.Store.Users.LoadUsers(persisted); err != nil {
				return nil, fmt.Errorf("load users_file %s: %w", cfg.UsersFile, err)
			}
		}
	}
	srv.Sentinel = sentinel.New(sentinel.DefaultConfig(cfg.BackupEndpoints, cfg.BackupDomains), func(hint sentinel.MigrateHint) {
		logger.Printf("[mirage-sentinel] ALERT (%s): %d confirmed replays from %d IPs -> broadcasting FrameMigrateHint!",
			hint.ThreatLevel, hint.ObservedReplays, hint.DistinctProbers)
		if raw, err := hint.Marshal(); err == nil {
			srv.Store.BroadcastMigrateHint(raw)
		}
	})
	return srv, nil
}

type clientHandshakeMeta struct {
	V   int    `json:"v"`
	ASN uint32 `json:"asn"`
}

func (s *Server) pushASNRecommendation(sess *session.Session, asn uint32) {
	if asn == 0 {
		return
	}
	rec, ok := s.ASNOracle.Recommend(asn)
	if !ok || rec.EstimatedDownLimit <= 0 {
		return
	}
	cur := sess.Policy()
	safeMax := int(float64(rec.EstimatedDownLimit) * 0.80)
	if safeMax >= 4500 {
		cur.PolicyID++
		cur.Name = "asn-collective-" + rec.StrategyName
		cur.CarrierByteBudgetMax = safeMax
		cur.CarrierByteBudgetMin = int(float64(safeMax) * 0.65)
		_ = sess.PushMorphPolicy(cur)
	}
}

func (s *Server) attachASNHandlers(sess *session.Session, clientMeta []byte, reporterID string, authenticatedUser bool) {
	// 1. If the new client declared its provider ASN in handshake metadata and ASNOracle already has
	//    a quorum-validated recommendation for this ASN, push it immediately via FrameMorphUpdate!
	if len(clientMeta) > 0 {
		var meta clientHandshakeMeta
		if err := json.Unmarshal(clientMeta, &meta); err == nil && meta.ASN > 0 {
			s.pushASNRecommendation(sess, meta.ASN)
		}
	}

	// 2. Accept FrameASNReport votes ONLY from authenticated multi-user accounts (uid:<hex>)!
	//    In single-user mode (authenticatedUser == false), reconnects cannot forge a quorum of distinct voters.
	sess.SetOnASNReport(func(raw []byte) {
		if !authenticatedUser || reporterID == "" {
			return
		}
		rep, err := telemetry.UnmarshalASNReport(raw)
		if err != nil {
			return
		}
		s.ASNOracle.Ingest(reporterID, rep)
		s.pushASNRecommendation(sess, rep.ASN)
	})
}

func (s *Server) handleSession(ctx context.Context, sess *session.Session) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-sess.Closed():
			cancel()
		}
	}()
	s.Logger.Printf("[mirage-server] new PQ-hybrid session %x established", sess.ID[:4])
	sess.SetOnDatagram(func(target string, payload []byte) {
		dataCopy := append([]byte(nil), payload...)
		select {
		case s.udpSem <- struct{}{}:
		default:
			// Bounded concurrency: shed excess UDP floods rather than exhausting goroutines.
			return
		}
		go func(dst string, data []byte) {
			defer func() { <-s.udpSem }()
			conn, err := s.DialPolicy.DialContext(ctx, "udp", dst)
			if err != nil {
				s.Logger.Printf("[mirage-server] UDP dial %s denied/failed: %v", dst, err)
				return
			}
			defer conn.Close()
			_, _ = conn.Write(data)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 4096)
			if n, err := conn.Read(buf); err == nil && n > 0 {
				_ = sess.SendDatagram(dst, buf[:n])
			}
		}(target, dataCopy)
	})

	for {
		st, err := sess.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.proxyOutboundStream(ctx, sess, st)
	}
}

func (s *Server) proxyOutboundStream(ctx context.Context, sess *session.Session, st *session.Stream) {
	defer st.Close()
	targetConn, err := s.DialPolicy.DialContext(ctx, "tcp", st.Target)
	if err != nil {
		s.Logger.Printf("[mirage-server] TCP dial %s blocked/failed: %v", st.Target, err)
		_ = sess.SendStreamOpenError(st.ID, err.Error())
		return
	}
	defer targetConn.Close()
	stop := context.AfterFunc(ctx, func() { _ = targetConn.Close() })
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(targetConn, st); err != nil {
			_ = targetConn.Close()
			_ = st.Close()
			return
		}
		if tc, ok := targetConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(st, targetConn); err != nil {
			_ = targetConn.Close()
			_ = st.Close()
			return
		}
		_ = st.CloseWrite()
	}()
	wg.Wait()
}

// Start launches all configured listeners and blocks until ctx is cancelled.
// Refuses to start TLSListen without a valid cert/key unless AllowSelfSigned is explicitly enabled for dev/test.
func (s *Server) Start(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	var certReloader *carrier.CertReloader
	carrier.SetServerBanner(s.Config.ServerBanner)

	if s.Config.AdminListen != "" {
		if _, err := s.startAdminAPI(ctx); err != nil {
			return err
		}
	}

	if s.Config.HTTPListen != "" {
		ln, err := net.Listen("tcp", s.Config.HTTPListen)
		if err != nil {
			return fmt.Errorf("listen http %s: %w", s.Config.HTTPListen, err)
		}
		s.HTTP = carrier.NewSub16KHTTPServer(s.Store, s.Config.DecoyAddr)
		s.HTTP.Sentinel = s.Sentinel
		s.Logger.Printf("[mirage-server] sub16k-http listening on %s (decoy=%q, ssrf_block=%v)",
			ln.Addr(), s.Config.DecoyAddr, !s.DialPolicy.AllowPrivateAndLoopback)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.HTTP.Serve(ctx, ln); err != nil {
				errCh <- err
			}
		}()
	}

	if s.Config.TLSListen != "" || s.Config.H2Listen != "" {
		if s.Config.TLSCertFile != "" && s.Config.TLSKeyFile != "" {
			rl, err := carrier.NewCertReloader(s.Config.TLSCertFile, s.Config.TLSKeyFile, s.Logger.Printf)
			if err != nil {
				return fmt.Errorf("tls cert: %w", err)
			}
			certReloader = rl
			if leaf := rl.Current().Leaf; leaf != nil {
				s.Logger.Printf("[mirage-server] TLS certificate CN=%s notAfter=%s (hot-reload on renewal enabled)",
					leaf.Subject.CommonName, leaf.NotAfter.UTC().Format(time.RFC3339))
			}
		}
	}

	if s.Config.TLSListen != "" {
		var cert tls.Certificate
		var err error
		if certReloader != nil {
			cert = *certReloader.Current()
		} else if s.Config.AllowSelfSigned {
			host := s.Config.SNIHost
			if host == "" {
				host = "cdn.edge-metrics.net"
			}
			s.Logger.Printf("[mirage-server] WARNING: using dev self-signed TLS cert for %s (DO NOT USE IN PRODUCTION)", host)
			cert, err = carrier.GenerateSelfSignedCert(host)
		} else {
			return errors.New("mirage/server: tls_listen requires valid tls_cert_file and tls_key_file (self-signed certs are disabled by default because DPI flags them; set allow_self_signed=true only for local testing)")
		}
		if err != nil {
			return fmt.Errorf("tls cert: %w", err)
		}
		ln, err := net.Listen("tcp", s.Config.TLSListen)
		if err != nil {
			return fmt.Errorf("listen tls %s: %w", s.Config.TLSListen, err)
		}
		s.TLS = carrier.NewTLSMimicServer(s.Store, s.Config.DecoyAddr, cert)
		carrier.UseCertReloader(s.TLS.TLSConfig, certReloader)
		s.TLS.Inner.Sentinel = s.Sentinel
		s.Logger.Printf("[mirage-server] tls-mimic listening on %s", ln.Addr())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.TLS.Serve(ctx, ln); err != nil {
				errCh <- err
			}
		}()
	}

	if s.Config.H2Listen != "" {
		var cert tls.Certificate
		var err error
		if certReloader != nil {
			cert = *certReloader.Current()
		} else if s.Config.AllowSelfSigned {
			host := s.Config.SNIHost
			if host == "" {
				host = "cdn.edge-metrics.net"
			}
			cert, err = carrier.GenerateSelfSignedCert(host)
		} else {
			return errors.New("mirage/server: h2_listen requires valid tls_cert_file and tls_key_file")
		}
		if err != nil {
			return fmt.Errorf("h2 tls cert: %w", err)
		}
		ln, err := net.Listen("tcp", s.Config.H2Listen)
		if err != nil {
			return fmt.Errorf("listen h2 %s: %w", s.Config.H2Listen, err)
		}
		s.H2 = carrier.NewH2Server(s.Store, cert, s.Sentinel)
		carrier.UseCertReloader(s.H2.TLSConfig, certReloader)
		s.Logger.Printf("[mirage-server] h2-utls (HTTP/2 CDN-compatible) listening on %s", ln.Addr())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.H2.Serve(ctx, ln); err != nil {
				errCh <- err
			}
		}()
	}

	if s.Config.UDPListen != "" {
		uaddr, err := net.ResolveUDPAddr("udp", s.Config.UDPListen)
		if err != nil {
			return fmt.Errorf("resolve udp %s: %w", s.Config.UDPListen, err)
		}
		uconn, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			return fmt.Errorf("listen udp %s: %w", s.Config.UDPListen, err)
		}
		s.UDP = carrier.NewUDPCPSServer(s.Store)
		s.Logger.Printf("[mirage-server] udp-cps listening on %s", uconn.LocalAddr())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.UDP.Serve(ctx, uconn); err != nil {
				errCh <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
		s.Store.CloseAll()
		wg.Wait()
		return nil
	case err := <-errCh:
		s.Store.CloseAll()
		return err
	}
}
