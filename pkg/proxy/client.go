package proxy

import (
	"context"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/probe"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/telemetry"
)

// ClientConfig configures a MIRAGE v4.0 client daemon:
//   - Zero-Shared-PSK per-user credentials (UserIDHex + UserSecret -> 56B SealedUserToken, PSK optional!)
//   - Transparent session recovery upon idle TTL expiry, server restart, or independent-server migration (D1)
//   - Clock skew resilience (±5m window + automatic HTTP Date sync for >90s skew) (D6)
//   - Live or non-blocking background binary threshold calibration (AutoProbeThreshold + BackgroundProbe)
//   - Packet-count + byte-budget connection rotation (MaxPacketsPerConn, H2MaxBytesPerConn) (2026 DPI)
//   - Domestic RU split-routing (BypassRU) keeping VPN exit IP off domestic bank/marketplace telemetry (D9)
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
	BackgroundProbe    bool     `json:"background_probe,omitempty"`     // Run binary calibration asynchronously after 1-RTT connect
	H2MaxBytesPerConn  int64    `json:"h2_max_bytes_per_conn"`          // Byte cap per H2 connection (0 = unlimited)
	MaxPacketsPerConn  int      `json:"max_packets_per_conn,omitempty"` // Estimated packet cap per TCP/H2 conn (2026 ~25-pkt freeze defense)
	BypassRU           bool     `json:"bypass_ru,omitempty"`            // Route Russian domestic domains/LAN directly, bypassing VPN
	ClientASN          uint32   `json:"client_asn"`                     // Manually configured provider ASN
	AllowAutoMigrate   bool     `json:"allow_auto_migrate"`             // Apply FrameMigrateHint across ALL TCP carriers
	Workers            int      `json:"workers"`
	PSK                string   `json:"psk,omitempty"` // Optional in multi-user mode (Zero-Shared-PSK!)
	X25519Pub          string   `json:"x25519_pub"`
	MLKEMPub           string   `json:"mlkem_pub"`
	UserIDHex          string   `json:"user_id_hex,omitempty"`
	UserSecret         string   `json:"user_secret,omitempty"`
}

// Client manages the MIRAGE PQ session, automatic re-handshake recovery, calibration,
// real ASN telemetry, migration handling, and local SOCKS5/HTTP proxy.
type Client struct {
	Config           ClientConfig
	Pub              *mcrypto.PublicBundle
	Circular         *desync.AutoCircular
	Session          *session.Session // Latest session snapshot (prefer CurrentSession() for concurrent access)
	LastProbe        probe.ThresholdResult
	ProbeConfig      *probe.Config // Optional override for testing
	ClockSkewForTest time.Duration // Optional artificial clock skew for testing D6 auto-sync
	MultiPath        *carrier.MultiPathClient
	OnMigrate        func(hint sentinel.MigrateHint)
	OnSessionChanged func(newSess *session.Session) // Notified on transparent re-handshake (e.g. Android L3 TUN)
	Logger           *log.Logger

	ReconnectCount atomic.Uint64

	sessMu         sync.RWMutex
	curSession     *session.Session
	localProxy     *LocalProxy
	sessionChanged chan struct{}
	probeMu        sync.RWMutex
	reconnectMu    sync.Mutex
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
		Config:         cfg,
		Pub:            pub,
		Circular:       ac,
		Logger:         logger,
		sessionChanged: make(chan struct{}),
	}, nil
}

// CurrentSession returns the currently active PQ session (thread-safe across automatic reconnects).
func (c *Client) CurrentSession() *session.Session {
	c.sessMu.RLock()
	defer c.sessMu.RUnlock()
	return c.curSession
}

// WaitSession waits for a live session, optionally excluding the one just lost.
func (c *Client) WaitSession(ctx context.Context, previous *session.Session) (*session.Session, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.sessMu.RLock()
		current, changed := c.curSession, c.sessionChanged
		c.sessMu.RUnlock()
		if current != nil && current != previous {
			select {
			case <-current.Closed():
			default:
				return current, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

func (c *Client) setSession(s *session.Session) {
	c.sessMu.Lock()
	c.curSession = s
	c.Session = s
	if c.sessionChanged != nil {
		close(c.sessionChanged)
	}
	c.sessionChanged = make(chan struct{})
	lp := c.localProxy
	cb := c.OnSessionChanged
	c.sessMu.Unlock()

	if lp != nil {
		lp.SwapSession(s)
	}
	if cb != nil {
		cb(s)
	}
}

func (c *Client) setLocalProxy(lp *LocalProxy) {
	c.sessMu.Lock()
	c.localProxy = lp
	cur := c.curSession
	c.sessMu.Unlock()
	if lp != nil && cur != nil {
		lp.SwapSession(cur)
	}
}

func (c *Client) setLastProbe(res probe.ThresholdResult) {
	c.probeMu.Lock()
	c.LastProbe = res
	c.probeMu.Unlock()
}

// ProbeSnapshot returns the latest completed calibration, including background results.
func (c *Client) ProbeSnapshot() probe.ThresholdResult {
	c.probeMu.RLock()
	defer c.probeMu.RUnlock()
	return c.LastProbe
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
	// 1. Wire FrameMigrateHint across ALL TCP carriers (MultiPath, Sub16K-HTTP, TLS-Mimic, Split-Asym, AND H2)!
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

	// 2. Real ongoing ASN telemetry loop (D7):
	//    - NEVER reports fake constants on connect.
	//    - Uses true network RTT (Server-Timing hold time already subtracted by carrier).
	//    - Emits an initial report once >=3 exchanges occur, then keeps updating whenever failures
	//      occur later (e.g. delayed blackhole) or every 10+ new exchanges!
	if c.Config.ClientASN > 0 && metricsFn != nil {
		go func() {
			ticker := time.NewTicker(120 * time.Millisecond)
			defer ticker.Stop()
			var lastTotal, lastOK, lastFail uint64
			sentFirst := false
			for {
				select {
				case <-ctx.Done():
					return
				case <-sess.Closed():
					return
				case <-ticker.C:
					okCnt, failCnt, rttMs := metricsFn()
					total := okCnt + failCnt
					if !sentFirst {
						if total < 3 {
							continue
						}
						sentFirst = true
					} else {
						if total-lastTotal < 10 && failCnt == lastFail {
							continue
						}
					}
					dOK := okCnt - lastOK
					dFail := failCnt - lastFail
					lastTotal, lastOK, lastFail = total, okCnt, failCnt

					pr := c.ProbeSnapshot()
					rep := telemetry.ASNReport{
						ASN:               c.Config.ClientASN,
						StrategyName:      stratName,
						CarrierMode:       c.Config.CarrierMode,
						MeasuredDownLimit: pr.DownlinkThreshold,
						MeasuredUpLimit:   pr.UplinkThreshold,
						Success:           dOK > dFail,
						RTTMs:             int(rttMs),
					}
					if raw, err := rep.Marshal(); err == nil {
						_ = sess.SendASNReport(raw)
					}
				}
			}
		}()
	}
}

// handleSessionExpired transparently re-handshakes a fresh PQ session when the server signals {"status":"reauth"}
// (idle TTL expiry, server restart, or migration to an independent backup server), swapping it seamlessly into LocalProxy & TUN (D1)!
func (c *Client) handleSessionExpired(
	ctx context.Context,
	expired *session.Session,
	rehandshakeFn func(context.Context) (*session.Session, error),
	runWorkersFn func(context.Context, *session.Session),
	stratName string,
	onMigrateApply func(sentinel.MigrateHint),
	metricsFn transportMetricsFn,
) {
	c.reconnectMu.Lock()
	defer c.reconnectMu.Unlock()

	// Another worker already recovered this expired session.
	if c.CurrentSession() != expired {
		return
	}
	_ = expired.Close()

	backoff := 150 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		newSess, err := rehandshakeFn(ctx)
		if err == nil && newSess != nil {
			if ctx.Err() != nil {
				_ = newSess.Close()
				return
			}
			c.wireSessionHooks(ctx, newSess, stratName, onMigrateApply, metricsFn)
			c.setSession(newSess)
			cnt := c.ReconnectCount.Add(1)
			c.Logger.Printf("[mirage-client] session transparently re-established (id=%x, reconnects=%d)", newSess.ID[:4], cnt)
			go runWorkersFn(ctx, newSess)
			return
		}
		wait := jitterBackoff(backoff)
		c.Logger.Printf("[mirage-client] re-handshake failed (%v), retrying in %v...", err, wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		backoff *= 2
		if backoff > 3*time.Second {
			backoff = 3 * time.Second
		}
	}
}

// jitterBackoff spreads retries uniformly over [d/2, 3d/2) so that after a server restart
// all clients do not retry the PQ handshake in lock-step (thundering herd).
func jitterBackoff(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return d/2 + time.Duration(mrand.Int64N(int64(d)))
}

// Connect establishes the Post-Quantum session, runs optional live/background binary calibration, and starts workers.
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
		h2Cli.MaxPacketsPerConn = c.Config.MaxPacketsPerConn
		h2Cli.ClockSkewForTest = c.ClockSkewForTest

		sess, proto, err := h2Cli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		c.Logger.Printf("[mirage-client] negotiated %s over uTLS(%s) (maxBytesPerConn=%d, maxPkts=%d)",
			proto, c.Config.TLSFingerprint, h2Cli.MaxBytesPerConn, h2Cli.MaxPacketsPerConn)

		onMigrate := func(h sentinel.MigrateHint) {
			h2Cli.SwitchEndpoint(h.BackupEndpoints[0], h.BackupDomains)
		}
		metricsFn := func() (uint64, uint64, int64) {
			return h2Cli.SuccessRequests.Load(), h2Cli.FailedRequests.Load(), h2Cli.LastRTTMs.Load()
		}
		h2Cli.OnSessionExpired = func(expired *session.Session) {
			c.handleSessionExpired(ctx, expired,
				func(rCtx context.Context) (*session.Session, error) {
					s, _, hErr := h2Cli.Handshake(rCtx)
					return s, hErr
				},
				func(rCtx context.Context, s *session.Session) { h2Cli.Run(rCtx, s, c.Config.Workers) },
				"h2-utls", onMigrate, metricsFn,
			)
		}

		c.setSession(sess)
		c.wireSessionHooks(ctx, sess, "h2-utls", onMigrate, metricsFn)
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
		onMigrate := func(h sentinel.MigrateHint) {
			var next []carrier.RelayEndpoint
			for i, addr := range h.BackupEndpoints {
				host := c.Config.DecoyHost
				if len(h.BackupDomains) > 0 {
					host = h.BackupDomains[i%len(h.BackupDomains)]
				}
				next = append(next, carrier.RelayEndpoint{Addr: addr, DecoyHost: host})
			}
			mp.ReplaceRelays(next)
		}
		mp.OnSessionExpired = func(expired *session.Session) {
			c.handleSessionExpired(ctx, expired,
				mp.Handshake,
				func(rCtx context.Context, s *session.Session) { mp.Run(rCtx, s, c.Config.Workers) },
				"multipath-cdn", onMigrate, nil,
			)
		}
		c.setSession(sess)
		c.wireSessionHooks(ctx, sess, "multipath-cdn", onMigrate, nil)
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
		cli.MaxPacketsPerConn = c.Config.MaxPacketsPerConn
		cli.ClockSkewForTest = c.ClockSkewForTest
		if c.Config.UseZapret2 {
			cli.SplitPoints = nil
		}
		if c.Config.AutoProbeThreshold && !c.Config.BackgroundProbe {
			pr := cli.CalibrateThreshold(ctx)
			c.setLastProbe(pr)
			c.Logger.Printf("[mirage-client] live binary threshold probe: %s", pr.Summary())
		} else {
			cli.SetEvade16KB(c.evade16KBSetting())
		}
		sess, err := cli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		if c.Config.AutoProbeThreshold && c.Config.BackgroundProbe {
			go func() {
				pr := cli.CalibrateThreshold(ctx)
				if ctx.Err() != nil {
					return
				}
				c.setLastProbe(pr)
				c.Logger.Printf("[mirage-client] background threshold probe: %s", pr.Summary())
			}()
		}
		onMigrate := func(h sentinel.MigrateHint) {
			host := c.Config.DecoyHost
			if len(h.BackupDomains) > 0 {
				host = h.BackupDomains[0]
			}
			cli.SwitchEndpoint(h.BackupEndpoints[0], host)
		}
		metricsFn := func() (uint64, uint64, int64) {
			return cli.SuccessRequests.Load(), cli.FailedRequests.Load(), cli.LastRTTMs.Load()
		}
		cli.OnSessionExpired = func(expired *session.Session) {
			c.handleSessionExpired(ctx, expired,
				cli.Handshake,
				func(rCtx context.Context, s *session.Session) { cli.Run(rCtx, s, c.Config.Workers) },
				"tls-mimic-utls", onMigrate, metricsFn,
			)
		}
		c.setSession(sess)
		c.wireSessionHooks(ctx, sess, "tls-mimic-utls", onMigrate, metricsFn)
		go cli.Run(ctx, sess, c.Config.Workers)
		return sess, nil

	case "split-asym":
		down := c.Config.DownlinkAddr
		if down == "" {
			down = c.Config.ServerAddr
		}
		cli := carrier.NewAsymSplitClient(c.Config.ServerAddr, down, c.Config.DecoyHost, c.Pub, c.Circular)
		cli.Uplink.ClockSkewForTest = c.ClockSkewForTest
		cli.Downlink.ClockSkewForTest = c.ClockSkewForTest
		sess, err := cli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		onMigrate := func(h sentinel.MigrateHint) {
			host := c.Config.DecoyHost
			if len(h.BackupDomains) > 0 {
				host = h.BackupDomains[0]
			}
			cli.Uplink.SwitchEndpoint(h.BackupEndpoints[0], host)
			cli.Downlink.SwitchEndpoint(h.BackupEndpoints[0], host)
		}
		metricsFn := func() (uint64, uint64, int64) {
			return cli.Uplink.SuccessRequests.Load() + cli.Downlink.SuccessRequests.Load(),
				cli.Uplink.FailedRequests.Load() + cli.Downlink.FailedRequests.Load(),
				cli.Uplink.LastRTTMs.Load()
		}
		cli.OnSessionExpired = func(expired *session.Session) {
			c.handleSessionExpired(ctx, expired,
				cli.Handshake,
				func(rCtx context.Context, s *session.Session) {
					cli.Run(rCtx, s, c.Config.Workers/2+1, c.Config.Workers/2+1)
				},
				"split-asym", onMigrate, metricsFn,
			)
		}
		c.setSession(sess)
		c.wireSessionHooks(ctx, sess, "split-asym", onMigrate, metricsFn)
		go cli.Run(ctx, sess, c.Config.Workers/2+1, c.Config.Workers/2+1)
		return sess, nil

	case "udp-cps":
		udpCli := carrier.NewUDPCPSClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Pub)
		sess, _, err := udpCli.HandshakeAndRun(ctx)
		if err == nil {
			c.setSession(sess)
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
		httpCli.ClockSkewForTest = c.ClockSkewForTest
		httpCli.MaxPacketsPerConn = c.Config.MaxPacketsPerConn
		httpCli.SetEvade16KB(true)
		sess, fErr := httpCli.Handshake(ctx)
		if fErr != nil {
			return nil, fErr
		}
		onMigrate := func(h sentinel.MigrateHint) {
			host := c.Config.DecoyHost
			if len(h.BackupDomains) > 0 {
				host = h.BackupDomains[0]
			}
			httpCli.SwitchEndpoint(h.BackupEndpoints[0], host)
		}
		metricsFn := func() (uint64, uint64, int64) {
			return httpCli.SuccessRequests.Load(), httpCli.FailedRequests.Load(), httpCli.LastRTTMs.Load()
		}
		httpCli.OnSessionExpired = func(expired *session.Session) {
			c.handleSessionExpired(ctx, expired,
				httpCli.Handshake,
				func(rCtx context.Context, s *session.Session) { httpCli.Run(rCtx, s, c.Config.Workers) },
				"udp-fallback-tcp", onMigrate, metricsFn,
			)
		}
		c.setSession(sess)
		c.wireSessionHooks(ctx, sess, "udp-fallback-tcp", onMigrate, metricsFn)
		go httpCli.Run(ctx, sess, c.Config.Workers)
		return sess, nil

	default: // "sub16k-http" or "auto"
		httpCli := carrier.NewSub16KHTTPClient(c.Config.ServerAddr, c.Config.DecoyHost, c.Pub, c.Circular)
		httpCli.ClientASN = c.Config.ClientASN
		httpCli.ProbeConfig = c.ProbeConfig
		httpCli.MaxPacketsPerConn = c.Config.MaxPacketsPerConn
		httpCli.ClockSkewForTest = c.ClockSkewForTest
		if c.Config.AutoProbeThreshold && !c.Config.BackgroundProbe {
			pr := httpCli.CalibrateThreshold(ctx)
			c.setLastProbe(pr)
			c.Logger.Printf("[mirage-client] live binary threshold probe: %s", pr.Summary())
		} else {
			httpCli.SetEvade16KB(c.evade16KBSetting())
		}
		sess, err := httpCli.Handshake(ctx)
		if err != nil {
			return nil, err
		}
		if c.Config.AutoProbeThreshold && c.Config.BackgroundProbe {
			go func() {
				pr := httpCli.CalibrateThreshold(ctx)
				if ctx.Err() != nil {
					return
				}
				c.setLastProbe(pr)
				c.Logger.Printf("[mirage-client] background threshold probe: %s", pr.Summary())
			}()
		}
		onMigrate := func(h sentinel.MigrateHint) {
			host := c.Config.DecoyHost
			if len(h.BackupDomains) > 0 {
				host = h.BackupDomains[0]
			}
			httpCli.SwitchEndpoint(h.BackupEndpoints[0], host)
		}
		metricsFn := func() (uint64, uint64, int64) {
			return httpCli.SuccessRequests.Load(), httpCli.FailedRequests.Load(), httpCli.LastRTTMs.Load()
		}
		httpCli.OnSessionExpired = func(expired *session.Session) {
			c.handleSessionExpired(ctx, expired,
				httpCli.Handshake,
				func(rCtx context.Context, s *session.Session) { httpCli.Run(rCtx, s, c.Config.Workers) },
				"sub16k-http", onMigrate, metricsFn,
			)
		}
		c.setSession(sess)
		c.wireSessionHooks(ctx, sess, "sub16k-http", onMigrate, metricsFn)
		go httpCli.Run(ctx, sess, c.Config.Workers)
		return sess, nil
	}
}

// Start connects the MIRAGE session and serves SOCKS5 (TCP + UDP ASSOCIATE) + HTTP CONNECT on LocalProxy,
// automatically surviving server session TTL expiry, server restarts, and independent-server migration!
func (c *Client) Start(ctx context.Context) error {
	sess, err := c.Connect(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if cur := c.CurrentSession(); cur != nil {
			_ = cur.SendSessionClose()
			_ = cur.Close()
		}
	}()

	ln, err := net.Listen("tcp", c.Config.LocalProxy)
	if err != nil {
		return fmt.Errorf("listen local proxy %s: %w", c.Config.LocalProxy, err)
	}
	c.Logger.Printf("[mirage-client] PQ session %x active (mode=%s, utls=%s, multiUser=%v, bypassRU=%v); SOCKS5/HTTP proxy on %s",
		sess.ID[:4], c.Config.CarrierMode, c.Config.TLSFingerprint, c.Pub.HasUserCreds, c.Config.BypassRU, ln.Addr())

	lp := NewLocalProxy(sess)
	lp.BypassRU = c.Config.BypassRU
	c.setLocalProxy(lp)
	return lp.Serve(ctx, ln)
}
