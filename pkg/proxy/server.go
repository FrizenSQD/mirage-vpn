package proxy

import (
	"context"
	"crypto/tls"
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

// ServerConfig configures a full multi-carrier MIRAGE server daemon.
type ServerConfig struct {
	Identity     mcrypto.IdentityConfig `json:"identity"`
	HTTPListen   string                 `json:"http_listen"`
	TLSListen    string                 `json:"tls_listen"`
	UDPListen    string                 `json:"udp_listen"`
	DecoyAddr    string                 `json:"decoy_addr"`
	SNIHost      string                 `json:"sni_host"`
	TLSCertFile  string                 `json:"tls_cert_file"`
	TLSKeyFile   string                 `json:"tls_key_file"`
	PolicyPreset string                 `json:"policy_preset"` // default | aggressive | low-entropy | tls
}

// Server orchestrates all incoming carriers and forwards SCL streams/datagrams to their real destinations.
type Server struct {
	Config  ServerConfig
	Store   *carrier.SessionStore
	HTTP    *carrier.Sub16KHTTPServer
	TLS     *carrier.TLSMimicServer
	UDP     *carrier.UDPCPSServer
	Logger  *log.Logger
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
	pol := selectPolicy(cfg.PolicyPreset)
	srv := &Server{
		Config: cfg,
		Logger: logger,
	}
	srv.Store = carrier.NewSessionStore(id, pol, func(sess *session.Session) {
		srv.handleSession(context.Background(), sess)
	})
	return srv, nil
}

func (s *Server) handleSession(ctx context.Context, sess *session.Session) {
	s.Logger.Printf("[mirage-server] new PQ-hybrid session %x established", sess.ID[:4])
	sess.OnDatagram = func(target string, payload []byte) {
		conn, err := net.DialTimeout("udp", target, 3*time.Second)
		if err != nil {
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
		go s.proxyOutboundStream(st)
	}
}

func (s *Server) proxyOutboundStream(st *session.Stream) {
	defer st.Close()
	targetConn, err := net.DialTimeout("tcp", st.Target, 8*time.Second)
	if err != nil {
		s.Logger.Printf("[mirage-server] dial %s failed: %v", st.Target, err)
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

// Start launches all configured listeners (Sub16K-HTTP, TLS-Mimic, UDP-CPS) and blocks until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	if s.Config.HTTPListen != "" {
		ln, err := net.Listen("tcp", s.Config.HTTPListen)
		if err != nil {
			return fmt.Errorf("listen http %s: %w", s.Config.HTTPListen, err)
		}
		s.HTTP = carrier.NewSub16KHTTPServer(s.Store, s.Config.DecoyAddr)
		s.Logger.Printf("[mirage-server] sub16k-http listening on %s (decoy=%q)", ln.Addr(), s.Config.DecoyAddr)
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
		} else {
			host := s.Config.SNIHost
			if host == "" {
				host = "cdn.edge-metrics.net"
			}
			cert, err = carrier.GenerateSelfSignedCert(host)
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
