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
	"github.com/mirage-vpn/mirage/pkg/probe"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/telemetry"
)

// ClientConfig configures a MIRAGE v3.1 client daemon with full end-to-end wired features:
//   - Per-user revocable credentials (UserIDHex + UserSecret -> 40B personal knock token)
//   - Live binary ISP threshold calibration (AutoProbeThreshold)
//   - Collective ASN reporting (ClientASN -> sends FrameASNReport & receives FrameMorphUpdate)
//   - Proactive ProbeSentinel migration handler (AllowAutoMigrate)
//   - HTTP/2 over uTLS with byte budget (H2MaxBytesPerConn) & MultiPath relays
type ClientConfig struct {
	LocalProxy         string   `json:"local_proxy"`
	CarrierMode        string   `json:"carrier_mode"` // tls-mimic | h2 | multipath | sub16k-http | udp-cps | split-asym
	ServerAddr         string   `json:"server_addr"`
	Relays             []string `json:"relays,omitempty"`
	DownlinkAddr       string   `json:"downlink_addr"`
	FallbackTCP        string   `json:"fallback_tcp"`
	DecoyHost          string   `json:"decoy_host"`
	DecoyHosts         []string `json:"decoy_hosts,omitempty"`
	TLSFingerprint     string   `json:"tls_fingerprint"` // chrome | firefox | ios | safari | randomized
	TLSInsecure        bool     `json:"tls_insecure"`
	UseZapret2         bool     `json:"use_zapret2"`
	Evade16KB          *bool    `json:"evade_16kb"`
	AutoProbeThreshold bool     `json:"auto_probe_threshold"` // Runs real binary threshold calibration on connect!
	H2MaxBytesPerConn  int64    `json:"h2_max_bytes_per_conn"`
	ClientASN          uint32   `json:"client_asn"`          // Optional ISP ASN for collective ASNOracle
	AllowAutoMigrate   bool     `json:"allow_auto_migrate"`  // Automatically switch relays on confirmed ProbeSentinel replay alert
	Workers            int      `json:"workers"`
	PSK                string   `json:"psk"`
	X25519Pub          string   `json:"x25519_pub"`
	MLKEMPub           string   `json:"mlkem_pub"`
	UserIDHex          string   `json:"user_id_hex,omitempty"`  // Per-user 16-hex ID (required on multi-user servers!)
	UserSecret         string   `json:"user_secret,omitempty"`  // Per-user base64 32B secret
}

// Client manages the MIRAGE PQ session, calibration, ASN reporting, migration handling, and local SOCKS5/HTTP proxy.
type Client struct {
	Config       ClientConfig
	Pub          *mcrypto.PublicBundle
	Circular     *desync.AutoCircular
	Session      *session.Session
	LastProbe    probe.ThresholdResult
	MultiPath    *carrier.MultiPathClient
	OnMigrate    func(hint sentinel.MigrateHint)
	Logger       *log.Logger
}

func NewClient(cfg ClientConfig, logger *log.Logger) (*Client, error) {
	pub, err := mcrypto.ParsePublicBundleWithUser(cfg.PSK, cfg.X25519Pub, cfg.MLKEMPub, cfg.UserIDHex, cfg.UserSecret)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.TLSFingerprint == "" {
		cfg.TLSFingerprint = "chrome"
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

func (c *Client) evade16KBSetting() bool {
	if c.Config.Evade16KB != nil {
		return *c.Config.Evade16KB
	}
	return true
}

func (c *Client) wireSessionHooks(sess *session.Session, mp *carrier.MultiPathClient, stratName string) {
	// 1. Wire ProbeSentinel early-warning handler (SetOnMigrateHint)!
	sess.SetOnMigrateHint(func(raw []byte) {
		hint, err := sentinel.UnmarshalMigrateHint(raw)
		if err != nil {
			return
		}
		c.Logger.Printf("[mirage-client] received ProbeSentinel MigrateHint (threat=%s, replays=%d, backups=%v)",
			hint.ThreatLevel, hint.ObservedReplays, hint.BackupEndpoints)
		if c.Config.AllowAutoMigrate && mp != nil && len(hint.BackupEndpoints) > 0 {
			var next []carrier.RelayEndpoint
			for i, addr := range hint.BackupEndpoints {
				host := c.Config.DecoyHost
				if len(hint.BackupDomains) > 0 {
					host = hint.BackupDomains[i%len(hint.BackupDomains)]
				}
				next = append(next, carrier.RelayEndpoint{Addr: addr, DecoyHost: host})
			}
			mp.ReplaceRelays(next)
			c.Logger.Printf("[mirage-client] proactively migrated MultiPath pool to %v", hint.BackupEndpoints)
		}
		if c.OnMigrate != nil {
			c.OnMigrate(hint)
		}
	})

	// 2. If ClientASN is configured, report observed calibration/connection outcome to the server ASNOracle!
	if c.Config.ClientASN > 0 {
		rep := telemetry.ASNReport{
			ASN:               c.Config.ClientASN,
			StrategyName:      stratName,
			CarrierMode:       c.Config.CarrierMode,
			MeasuredDownLimit: c.LastProbe.DownlinkThreshold,
			MeasuredUpLimit:   c.LastProbe.UplinkThreshold,
			Success:           true,
			RTTMs:             50,
		}
		if raw, err := rep.Marshal(); err == nil {
			_ = sess.SendASNReport(raw)
		}
	}
}

// Connect establishes the Post-Quantum session, optionally runs live binary ISP threshold calibration,
// wires FrameMigrateHint & FrameASNReport, and starts the carrier workers.
func (c *Client) Connect(ctx context.Context) (*session.Session, error) {
	switch c.Config.CarrierMode {
	case "h2", "h2-utls":
		hosts := c.Config.DecoyHosts
		if len(hosts) == 0 && c.Config.DecoyHost != "" {
			hosts = []string{c.Config.DecoyHost}
		}
		h2Cli := carrier.NewH2Client(c.Config.ServerAddr, hosts, c.Config.TLSFingerprint, c.Config.TLSInsecure, c.Pub)
		h2Cli.ClientASN = c.Config.ClientASN
		h2Cli.MaxBytesPerConn = c.Config.H2MaxBytesPerConn
		sess, proto, err := h2Cli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		c.Logger.Printf("[mirage-client] negotiated %s over uTLS(%s) (maxBytesPerConn=%d)", proto, c.Config.TLSFingerprint, h2Cli.MaxBytesPerConn)
		c.Session = sess
		c.wireSessionHooks(sess, nil, "h2-utls")
		go h2Cli.Run(ctx, sess, c.Config.Workers)
		return sess, nil

	case "multipath":
		var eps []carrier.RelayEndpoint
		for i, addr := range c.Config.Relays {
			host := c.Config.DecoyHost
			if len(c.Config.DecoyHosts) > 0 {
				host = c.Config.DecoyHosts[i%len(c.Config.DecoyHosts)]
			}
			eps = append(eps, carrier.RelayEndpoint{Addr: addr, DecoyHost: host})
		}
		if len(eps) == 0 {
			eps = []carrier.RelayEndpoint{{Addr: c.Config.ServerAddr, DecoyHost: c.Config.DecoyHost}}
		}
		mp := carrier.NewMultiPathClient(eps, c.Pub, 12800, c.Circular)
		c.MultiPath = mp
		sess, err := mp.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		c.Session = sess
		c.wireSessionHooks(sess, mp, "multipath-cdn")
		go mp.Run(ctx, sess, c.Config.Workers)
		return sess, nil

	case "tls-mimic":
		cli := carrier.NewTLSMimicClient(
			c.Config.ServerAddr,
			c.Config.DecoyHost,
			c.Config.TLSFingerprint,
			c.Config.TLSInsecure,
			c.Pub,
			c.Circular,
		)
		cli.ClientASN = c.Config.ClientASN
		if c.Config.UseZapret2 {
			cli.SplitPoints = nil
		}
		if c.Config.AutoProbeThreshold {
			c.LastProbe = cli.CalibrateThreshold(ctx)
			c.Logger.Printf("[mirage-client] live binary threshold probe: %s", c.LastProbe.Summary())
		} else {
			cli.SetEvade16KB(c.evade16KBSetting())
		}
		sess, err := cli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		c.Session = sess
		c.wireSessionHooks(sess, nil, "tls-mimic-utls")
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
		c.wireSessionHooks(sess, nil, "split-asym")
		go cli.Run(ctx, sess, c.Config.Workers/2+1, c.Config.Workers/2+1)
		return sess, nil

	case "udp-cps":
		udpCli := carrier.NewUDPCPSClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Pub)
		sess, _, err := udpCli.HandshakeAndRun(ctx)
		if err == nil {
			c.Session = sess
			c.wireSessionHooks(sess, nil, "udp-cps")
			return sess, nil
		}
		c.Circular.ReportUDPBlackhole()
		if c.Config.FallbackTCP == "" {
			return nil, fmt.Errorf("udp-cps blocked and no fallback_tcp configured: %w", err)
		}
		c.Logger.Printf("[mirage-client] UDP-CPS blocked (%v) -> evacuating to Sub-16KB HTTP on %s", err, c.Config.FallbackTCP)
		httpCli := carrier.NewSub16KHTTPClient(c.Config.FallbackTCP, c.Config.DecoyHost, c.Pub, c.Circular)
		httpCli.ClientASN = c.Config.ClientASN
		httpCli.SetEvade16KB(true)
		sess, fErr := httpCli.Handshake(ctx)
		if fErr != nil {
			return nil, fErr
		}
		c.Session = sess
		c.wireSessionHooks(sess, nil, "udp-fallback-tcp")
		go httpCli.Run(ctx, sess, c.Config.Workers)
		return sess, nil

	default: // "sub16k-http" or "auto"
		httpCli := carrier.NewSub16KHTTPClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Pub, c.Circular)
		httpCli.ClientASN = c.Config.ClientASN
		if c.Config.AutoProbeThreshold {
			c.LastProbe = httpCli.CalibrateThreshold(ctx)
			c.Logger.Printf("[mirage-client] live binary threshold probe: %s", c.LastProbe.Summary())
		} else {
			httpCli.SetEvade16KB(c.evade16KBSetting())
		}
		sess, err := httpCli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		c.Session = sess
		c.wireSessionHooks(sess, nil, "sub16k-http")
		go httpCli.Run(ctx, sess, c.Config.Workers)
		return sess, nil
	}
}

// Start connects the MIRAGE session and serves SOCKS5 (TCP + UDP ASSOCIATE) + HTTP CONNECT on LocalProxy.
func (c *Client) Start(ctx context.Context) error {
	sess, err := c.Connect(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = sess.SendSessionClose()
		_ = sess.Close()
	}()

	ln, err := net.Listen("tcp", c.Config.LocalProxy)
	if err != nil {
		return fmt.Errorf("listen local proxy %s: %w", c.Config.LocalProxy, err)
	}
	c.Logger.Printf("[mirage-client] PQ session %x active (mode=%s, utls=%s, multiUser=%v); SOCKS5/HTTP proxy on %s",
		sess.ID[:4], c.Config.CarrierMode, c.Config.TLSFingerprint, c.Pub.HasUserCreds, ln.Addr())

	lp := NewLocalProxy(sess)
	return lp.Serve(ctx, ln)
}
