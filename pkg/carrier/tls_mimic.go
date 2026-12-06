package carrier

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
)

const carrierTagTLS = "tls-mimic"

// ParseUTLSFingerprint maps a human-readable browser name to an authentic refraction-networking/utls ClientHelloID.
// Eliminates Go's recognizable crypto/tls JA3/JA4 fingerprint in favor of genuine browser ClientHello profiles.
func ParseUTLSFingerprint(name string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "randomized", "random":
		return utls.HelloRandomizedALPN
	default: // "chrome" or empty
		return utls.HelloChrome_Auto
	}
}

// TLSMimicServer wraps Sub16KHTTPServer inside TLS 1.3 with RFC-accurate SilentMirror fallback.
// Note: Production deployments MUST supply a genuine CA-issued certificate (Let's Encrypt / ACME)
// or terminate TLS via a real nginx/Caddy front proxy.
type TLSMimicServer struct {
	Inner     *Sub16KHTTPServer
	TLSConfig *tls.Config
}

func NewTLSMimicServer(store *SessionStore, decoyAddr string, cert tls.Certificate) *TLSMimicServer {
	inner := NewSub16KHTTPServer(store, decoyAddr)
	inner.CarrierTag = carrierTagTLS
	return &TLSMimicServer{
		Inner: inner,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		},
	}
}

func (s *TLSMimicServer) Serve(ctx context.Context, rawLn net.Listener) error {
	tlsLn := tls.NewListener(rawLn, s.TLSConfig)
	return s.Inner.Serve(ctx, tlsLn)
}

// NewTLSMimicClient creates a TLS 1.3 carrier client using authentic browser uTLS fingerprints
// (Chrome / Firefox / iOS / Safari / Randomized) instead of Go's standard crypto/tls fingerprint.
func NewTLSMimicClient(
	serverAddr string,
	sni string,
	fingerprint string,
	insecureSkipVerify bool,
	pub *mcrypto.PublicBundle,
	circular *desync.AutoCircular,
) *Sub16KHTTPClient {
	if sni == "" {
		sni = "cdn.edge-metrics.net"
	}
	helloID := ParseUTLSFingerprint(fingerprint)
	c := NewSub16KHTTPClient(serverAddr, sni, pub, circular)
	c.CarrierTag = carrierTagTLS
	// IMPORTANT: Never split ClientHello at byte 5 in Go userspace when Zapret 2.0 may run below us,
	// because nfqws2 IsTLSHello requires >=6 bytes in the first TCP segment and midsld needs the full SNI!
	// Splitting is left cleanly to nfqws2/winws2 (one splitter only, zero conflict).
	c.SplitPoints = nil

	c.CustomDial = func(ctx context.Context, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 8 * time.Second}
		rawConn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		var baseConn net.Conn = rawConn
		if len(c.SplitPoints) > 0 {
			baseConn = &firstWriteSplitConn{
				Conn:        rawConn,
				splitPoints: c.SplitPoints,
			}
		}
		_, currentSNI := c.currentEndpoint()
		if currentSNI == "" {
			currentSNI = sni
		}
		uCfg := &utls.Config{
			ServerName:         currentSNI,
			InsecureSkipVerify: insecureSkipVerify,
		}
		uConn := utls.UClient(baseConn, uCfg, helloID)
		if err := uConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("utls(%s) handshake: %w", helloID.Str(), err)
		}
		return uConn, nil
	}
	return c
}
