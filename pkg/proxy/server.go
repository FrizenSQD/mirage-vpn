package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

// ServerConfig configures a hardened multi-carrier MIRAGE server daemon.
type ServerConfig struct {
	Identity               mcrypto.IdentityConfig `json:"identity"`
	HTTPListen             string                 `json:"http_listen"`
	TLSListen              string                 `json:"tls_listen"`
	UDPListen              string                 `json:"udp_listen"`
	DecoyAddr              string                 `json:"decoy_addr"`
	SNIHost                string                 `json:"sni_host"`
	TLSCertFile            string                 `json:"tls_cert_file"`
	TLSKeyFile             string                 `json:"tls_key_file"`
	AllowSelfSigned        bool                   `json:"allow_self_signed"`          // MUST be false in production!
	AllowPrivateTargets    bool                   `json:"allow_private_targets"`      // SSRF protection: false by default!
	SessionIdleTimeoutSec  int                    `json:"session_idle_timeout_sec"`   // default 300s
	MaxSessions            int                    `json:"max_sessions"`               // default 4096
	PolicyPreset           string                 `json:"policy_preset"`              // default | aggressive | low-entropy | tls
}

// Server orchestrates all incoming carriers and forwards validated SCL streams/datagrams to real destinations.
type Server struct {
	Config     ServerConfig
	DialPolicy DialPolicy
	Store      *carrier.SessionStore
	HTTP       *carrier.Sub16KHTTPServer
	TLS        *carrier.TLSMimicServer
	UDP        *carrier.UDPCPSServer
	Logger     *log.Logger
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
		Logger:     logger,
	}
	srv.Store = carrier.NewSessionStoreWithLimits(id, pol, idleTimeout, maxSess, func(sess *session.Session) {
		srv.handleSession(context.Background(), sess)
	})
	return srv, nil
}

func (s *Server) handleSession(ctx context.Context, sess *session.Session) {
	s.Logger.Printf("[mirage-server] new PQ-hybrid session %x established", sess.ID[:4])
	sess.OnDatagram = func(target string, payload []byte) {
		conn, err := s.DialPolicy.DialContext(ctx, "udp", target)
		if err != nil {
			s.Logger.Printf("[mirage-server] UDP dial %s denied/failed: %v", target, err)
			return
		}
		defer conn.Close()
		_, _ = conn.Write(payload)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		if n, err := conn.Read(buf); err == nil && n > 0 {
			_ = sess.SendDatagram(target, buf[:n])
		}
	}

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

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, st)
		if tc, ok := targetConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(st, targetConn)
		_ = st.CloseWrite()
	}()
	wg.Wait()
}

// Start launches all configured listeners and blocks until ctx is cancelled.
// Refuses to start TLSListen without a valid cert/key unless AllowSelfSigned is explicitly enabled for dev/test.
func (s *Server) Start(ctx context.Context) error {
	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	if s.Config.HTTPListen != "" {
		ln, err := net.Listen("tcp", s.Config.HTTPListen)
		if err != nil {
			return fmt.Errorf("listen http %s: %w", s.Config.HTTPListen, err)
		}
		s.HTTP = carrier.NewSub16KHTTPServer(s.Store, s.Config.DecoyAddr)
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

	if s.Config.TLSListen != "" {
		var cert tls.Certificate
		var err error
		if s.Config.TLSCertFile != "" && s.Config.TLSKeyFile != "" {
			cert, err = tls.LoadX509KeyPair(s.Config.TLSCertFile, s.Config.TLSKeyFile)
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
		s.Logger.Printf("[mirage-server] tls-mimic listening on %s", ln.Addr())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.TLS.Serve(ctx, ln); err != nil {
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
