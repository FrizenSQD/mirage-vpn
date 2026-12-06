package proxy

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/probe"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/telemetry"
)

// ClientConfig configures a MIRAGE v3.2 client daemon:
//   - Per-user revocable credentials (UserIDHex + UserSecret -> 40B personal knock token)
//   - Live binary ISP threshold calibration with per-chunk idle stall detector (AutoProbeThreshold)
//   - Real-telemetry ASN reporting (ClientASN -> sent ONLY after real traffic exchanges, never fake constants)
//   - Proactive migration handler (AllowAutoMigrate -> works across MultiPath, TLS-Mimic, HTTP, AND H2!)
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
	AutoProbeThreshold bool     `json:"auto_probe_threshold"`
	H2MaxBytesPerConn  int64    `json:"h2_max_bytes_per_conn"`
	ClientASN          uint32   `json:"client_asn"`         // Manually configured provider ASN (e.g. from local GeoIP/script)
	AllowAutoMigrate   bool     `json:"allow_auto_migrate"` // Apply FrameMigrateHint across MultiPath / HTTP / TLS / H2
	Workers            int      `json:"workers"`
	PSK                string   `json:"psk"`
	X25519Pub          string   `json:"x25519_pub"`
	MLKEMPub           string   `json:"mlkem_pub"`
	UserIDHex          string   `json:"user_id_hex,omitempty"`
	UserSecret         string   `json:"user_secret,omitempty"`
}

// Client manages the MIRAGE PQ session, calibration, real ASN telemetry, migration handling, and local SOCKS5/HTTP proxy.
type Client struct {
	Config      ClientConfig
	Pub         *mcrypto.PublicBundle
	Circular    *desync.AutoCircular
	Session     *session.Session
	LastProbe   probe.ThresholdResult
	ProbeConfig *probe.Config // Optional override for testing
	MultiPath   *carrier.MultiPathClient
	OnMigrate   func(hint sentinel.MigrateHint)
	Logger      *log.Logger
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

type transportMetricsFn func() (okCount, failCount uint64, lastRTTMs int64)

func (c *Client) wireSessionHooks(
	ctx context.Context,
	sess *session.Session,
	stratName string,
	onMigrateApply func(hint sentinel.MigrateHint),
	metricsFn transportMetricsFn,
) {
	// 1. Wire FrameMigrateHint across ALL TCP carriers (MultiPath, Sub16K-HTTP, TLS-Mimic, AND H2)!
	sess.SetOnMigrateHint(func(raw []byte) {
		hint, err := sentinel.UnmarshalMigrateHint(raw)
		if err != nil {
			return
		}
		c.Logger.Printf("[mirage-client] received FrameMigrateHint (reason=%s, threat=%s, backups=%v)",
			hint.Reason, hint.ThreatLevel, hint.BackupEndpoints)
		if c.Config.AllowAutoMigrate && onMigrateApply != nil && len(hint.BackupEndpoints) > 0 {
			onMigrateApply(hint)
		}
		if c.OnMigrate != nil {
			c.OnMigrate(hint)
		}
	})

	// 2. Real ASN telemetry loop: NEVER reports fake Success=true/RTT=50 on connect!
	//    Waits until real traffic has occurred (>= 3 real exchanges), then reports ACTUAL success ratio,
	//    ACTUAL measured RTT, and ACTUAL binary-probed thresholds!
	if c.Config.ClientASN > 0 && metricsFn != nil {
		go func() {
			ticker := time.NewTicker(120 * time.Millisecond)
			defer ticker.Stop()
			reported := false
			for {
				select {
				case <-ctx.Done():
					return
				case <-sess.Closed():
					return
				case <-ticker.C:
					okCnt, failCnt, rttMs := metricsFn()
					if okCnt+failCnt < 3 {
						continue // Wait for genuine observed exchanges!
					}
					if reported {
						return
					}
					reported = true
					rep := telemetry.ASNReport{
						ASN:               c.Config.ClientASN,
						StrategyName:      stratName,
						CarrierMode:       c.Config.CarrierMode,
						MeasuredDownLimit: c.LastProbe.DownlinkThreshold,
						MeasuredUpLimit:   c.LastProbe.UplinkThreshold,
						Success:           okCnt > failCnt,
						RTTMs:             int(rttMs),
					}
					if raw, err := rep.Marshal(); err == nil {
						_ = sess.SendASNReport(raw)
					}
					return
				}
			}
		}()
	}
}

// Connect establishes the Post-Quantum session, runs optional live binary calibration, and starts workers.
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
		c.wireSessionHooks(ctx, sess, "h2-utls", func(h sentinel.MigrateHint) {
			h2Cli.SwitchEndpoint(h.BackupEndpoints[0], h.BackupDomains)
		}, func() (uint64, uint64, int64) {
			return h2Cli.SuccessRequests.Load(), h2Cli.FailedRequests.Load(), h2Cli.LastRTTMs.Load()
		})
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
		c.wireSessionHooks(ctx, sess, "multipath-cdn", func(h sentinel.MigrateHint) {
			var next []carrier.RelayEndpoint
			for i, addr := range h.BackupEndpoints {
				host := c.Config.DecoyHost
				if len(h.BackupDomains) > 0 {
					host = h.BackupDomains[i%len(h.BackupDomains)]
				}
				next = append(next, carrier.RelayEndpoint{Addr: addr, DecoyHost: host})
			}
			mp.ReplaceRelays(next)
		}, nil)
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
		cli.ProbeConfig = c.ProbeConfig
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
		c.wireSessionHooks(ctx, sess, "tls-mimic-utls", func(h sentinel.MigrateHint) {
			host := c.Config.DecoyHost
			if len(h.BackupDomains) > 0 {
				host = h.BackupDomains[0]
			}
			cli.SwitchEndpoint(h.BackupEndpoints[0], host)
		}, func() (uint64, uint64, int64) {
			return cli.SuccessRequests.Load(), cli.FailedRequests.Load(), cli.LastRTTMs.Load()
		})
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
		c.wireSessionHooks(ctx, sess, "split-asym", func(h sentinel.MigrateHint) {
			host := c.Config.DecoyHost
			if len(h.BackupDomains) > 0 {
				host = h.BackupDomains[0]
			}
			cli.Uplink.SwitchEndpoint(h.BackupEndpoints[0], host)
			cli.Downlink.SwitchEndpoint(h.BackupEndpoints[0], host)
		}, func() (uint64, uint64, int64) {
			return cli.Uplink.SuccessRequests.Load() + cli.Downlink.SuccessRequests.Load(),
				cli.Uplink.FailedRequests.Load() + cli.Downlink.FailedRequests.Load(),
				cli.Uplink.LastRTTMs.Load()
		})
		go cli.Run(ctx, sess, c.Config.Workers/2+1, c.Config.Workers/2+1)
		return sess, nil

	case "udp-cps":
		udpCli := carrier.NewUDPCPSClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Pub)
		sess, _, err := udpCli.HandshakeAndRun(ctx)
		if err == nil {
			c.Session = sess
			c.wireSessionHooks(ctx, sess, "udp-cps", nil, nil)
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
		c.wireSessionHooks(ctx, sess, "udp-fallback-tcp", func(h sentinel.MigrateHint) {
			host := c.Config.DecoyHost
			if len(h.BackupDomains) > 0 {
				host = h.BackupDomains[0]
			}
			httpCli.SwitchEndpoint(h.BackupEndpoints[0], host)
		}, func() (uint64, uint64, int64) {
			return httpCli.SuccessRequests.Load(), httpCli.FailedRequests.Load(), httpCli.LastRTTMs.Load()
		})
		go httpCli.Run(ctx, sess, c.Config.Workers)
		return sess, nil

	default: // "sub16k-http" or "auto"
		httpCli := carrier.NewSub16KHTTPClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Pub, c.Circular)
		httpCli.ClientASN = c.Config.ClientASN
		httpCli.ProbeConfig = c.ProbeConfig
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
		c.wireSessionHooks(ctx, sess, "sub16k-http", func(h sentinel.MigrateHint) {
			host := c.Config.DecoyHost
			if len(h.BackupDomains) > 0 {
				host = h.BackupDomains[0]
			}
			httpCli.SwitchEndpoint(h.BackupEndpoints[0], host)
		}, func() (uint64, uint64, int64) {
			return httpCli.SuccessRequests.Load(), httpCli.FailedRequests.Load(), httpCli.LastRTTMs.Load()
		})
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
