package carrier

import (
	"context"
	"crypto/tls"
	"net"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
)

const carrierTagTLS = "tls-mimic"

// TLSMimicServer wraps Sub16KHTTPServer inside genuine TLS 1.3 with SilentMirror fallback.
// Every ephemeral TLS socket stays strictly below the 16KB TSPU saturation point while
// appearing as standard browser HTTPS traffic to any passive or active DPI observer.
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

// NewTLSMimicClient creates a Sub-16KB TLS 1.3 carrier client with customizable SNI and ClientHello splitting.
func NewTLSMimicClient(serverAddr, sni string, insecureSkipVerify bool, pub *mcrypto.PublicBundle, circular *desync.AutoCircular) *Sub16KHTTPClient {
	if sni == "" {
		sni = "cdn.edge-metrics.net"
	}
	c := NewSub16KHTTPClient(serverAddr, sni, pub, circular)
	c.CarrierTag = carrierTagTLS
	c.SplitPoints = []int{5, 24} // Cooperative ClientHello record split
	c.TLSConfig = &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         sni,
		InsecureSkipVerify: insecureSkipVerify,
		NextProtos:         []string{"http/1.1"},
	}
	return c
}
