package proxy

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/session"
)

// ClientConfig configures a MIRAGE VPN client daemon with SOCKS5/HTTP proxy and adaptive carriers.
type ClientConfig struct {
	LocalProxy   string `json:"local_proxy"`   // e.g. "127.0.0.1:1080"
	CarrierMode  string `json:"carrier_mode"`  // sub16k-http | tls-mimic | udp-cps | split-asym | auto
	ServerAddr   string `json:"server_addr"`   // primary endpoint (HTTP or TLS or UDP)
	DownlinkAddr string `json:"downlink_addr"` // optional separate downlink endpoint for split-asym (XHTTP-style)
	FallbackTCP  string `json:"fallback_tcp"`  // TCP sub16k-http fallback when udp-cps is blocked
	DecoyHost    string `json:"decoy_host"`    // SNI / HTTP Host
	TLSInsecure  bool   `json:"tls_insecure"`
	Workers      int    `json:"workers"`
	PSK          string `json:"psk"`
	X25519Pub    string `json:"x25519_pub"`
	MLKEMPub     string `json:"mlkem_pub"`
}

// Client manages the MIRAGE PQ session, AutoCircular adaptive strategy, and local SOCKS5/HTTP proxy.
type Client struct {
	Config   ClientConfig
	Pub      *mcrypto.PublicBundle
	Circular *desync.AutoCircular
	Session  *session.Session
	Logger   *log.Logger
}

func NewClient(cfg ClientConfig, logger *log.Logger) (*Client, error) {
	pub, err := mcrypto.ParsePublicBundle(cfg.PSK, cfg.X25519Pub, cfg.MLKEMPub)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	ac := desync.NewAutoCircular(desync.DefaultStrategies(), func(oldS, newS desync.Strategy, reason string) {
		logger.Printf("[mirage-client] AutoCircular switch: %s -> %s (%s)", oldS.Name, newS.Name, reason)
	})
	return &Client{
		Config:   cfg,
		Pub:      pub,
		Circular: ac,
		Logger:   logger,
	}, nil
}

// Connect establishes the Post-Quantum session using the configured carrier (with automatic UDP->TCP evacuation!).
func (c *Client) Connect(ctx context.Context) (*session.Session, error) {
	switch c.Config.CarrierMode {
	case "tls-mimic":
		cli := carrier.NewTLSMimicClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Config.TLSInsecure, c.Pub, c.Circular)
		sess, err := cli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		c.Session = sess
		go cli.Run(ctx, sess, c.Config.Workers)
		return sess, nil

	case "split-asym":
		down := c.Config.DownlinkAddr
		if down == "" {
			down = c.Config.ServerAddr
		}
		cli := carrier.NewAsymSplitClient(c.Config.ServerAddr, down, c.Config.DecoyHost, c.Pub, c.Circular)
		sess, err := cli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		c.Session = sess
		go cli.Run(ctx, sess, c.Config.Workers/2+1, c.Config.Workers/2+1)
		return sess, nil

	case "udp-cps":
		udpCli := carrier.NewUDPCPSClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Pub)
		sess, _, err := udpCli.HandshakeAndRun(ctx)
		if err == nil {
			c.Session = sess
			return sess, nil
		}
		// Automatic AutoCircular evacuation to TCP Sub-16KB HTTP if UDP/QUIC is blackholed by TSPU!
		c.Circular.ReportUDPBlackhole()
		if c.Config.FallbackTCP == "" {
			return nil, fmt.Errorf("udp-cps blocked and no fallback_tcp configured: %w", err)
		}
		c.Logger.Printf("[mirage-client] UDP-CPS blocked (%v) -> evacuating to Sub-16KB HTTP on %s", err, c.Config.FallbackTCP)
		httpCli := carrier.NewSub16KHTTPClient(c.Config.FallbackTCP, c.Config.DecoyHost, c.Pub, c.Circular)
		sess, fErr := httpCli.Handshake(ctx)
		if fErr != nil {
			return nil, fErr
		}
		c.Session = sess
		go httpCli.Run(ctx, sess, c.Config.Workers)
		return sess, nil

	default: // "sub16k-http" or "auto"
		httpCli := carrier.NewSub16KHTTPClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Pub, c.Circular)
		sess, err := httpCli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		c.Session = sess
		go httpCli.Run(ctx, sess, c.Config.Workers)
		return sess, nil
	}
}

// Start connects the MIRAGE session and serves SOCKS5 + HTTP CONNECT on LocalProxy until ctx is cancelled.
func (c *Client) Start(ctx context.Context) error {
	sess, err := c.Connect(ctx)
	if err != nil {
		return err
	}
	defer sess.Close()

	ln, err := net.Listen("tcp", c.Config.LocalProxy)
	if err != nil {
		return fmt.Errorf("listen local proxy %s: %w", c.Config.LocalProxy, err)
	}
	c.Logger.Printf("[mirage-client] PQ session %x active (mode=%s); SOCKS5/HTTP proxy on %s",
		sess.ID[:4], c.Config.CarrierMode, ln.Addr())

	lp := NewLocalProxy(sess)
	return lp.Serve(ctx, ln)
}
