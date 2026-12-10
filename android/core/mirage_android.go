package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/mirage-vpn/mirage/pkg/probe"
	"github.com/mirage-vpn/mirage/pkg/proxy"
	"github.com/mirage-vpn/mirage/pkg/routing"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/sharelink"
)

type ringLogWriter struct {
	mu    sync.Mutex
	lines []string
}

func (w *ringLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	if line != "" {
		w.mu.Lock()
		w.lines = append(w.lines, line)
		if len(w.lines) > 45 {
			w.lines = w.lines[len(w.lines)-45:]
		}
		w.mu.Unlock()
	}
	return len(p), nil
}

func (w *ringLogWriter) Snapshot() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, len(w.lines))
	copy(out, w.lines)
	return out
}

func (w *ringLogWriter) Clear() {
	w.mu.Lock()
	w.lines = nil
	w.mu.Unlock()
}

type vpnEngine struct {
	mu           sync.Mutex
	running      bool
	state        string
	server       string
	mode         string
	profileName  string
	probePending bool
	generation   uint64
	startedAt    time.Time

	cancel   context.CancelFunc
	cli      *proxy.Client
	sess     *session.Session
	dev      device.Device
	netStack *stack.Stack

	traffic *tunnelTraffic
	logs    *ringLogWriter
}

// A stopped TUN never updates the new TUN's counters or UDP associations.
type tunnelTraffic struct {
	txBytes  atomic.Uint64
	rxBytes  atomic.Uint64
	active   atomic.Int64
	udpMu    sync.RWMutex
	udpPeers map[string]adapter.UDPConn
}

var engine = &vpnEngine{
	state: "disconnected",
	logs:  &ringLogWriter{},
}

type tunTransportHandler struct {
	ctx     context.Context
	traffic *tunnelTraffic
	cli     *proxy.Client
}

func (e *vpnEngine) currentSession() *session.Session {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sess
}

func (h *tunTransportHandler) openStream(ctx context.Context, dst string) (*session.Stream, *session.Session, error) {
	sess, err := h.cli.WaitSession(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	st, err := sess.OpenStream(ctx, dst)
	if !errors.Is(err, session.ErrSessionClosed) {
		return st, sess, err
	}
	// The handshaking carrier may still be establishing the replacement.
	sess, err = h.cli.WaitSession(ctx, sess)
	if err != nil {
		return nil, nil, err
	}
	st, err = sess.OpenStream(ctx, dst)
	return st, sess, err
}

func isLocalOrPrivateIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified()
}

// isIPv6Dest reports native IPv6 destinations. The TUN captures ::/0 only to prevent leaks;
// IPv6 flows are dropped (AAAA answers are suppressed) so apps fall back to IPv4 via MIRAGE.
func isIPv6Dest(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	return err == nil && addr.Unmap().Is6()
}

func (h *tunTransportHandler) HandleTCP(conn adapter.TCPConn) {
	go func() {
		defer conn.Close()
		id := conn.ID()
		dstIP := id.LocalAddress.String()
		if isLocalOrPrivateIP(dstIP) || isIPv6Dest(dstIP) {
			return
		}
		dst := net.JoinHostPort(dstIP, strconv.Itoa(int(id.LocalPort)))

		openCtx, cancel := context.WithTimeout(h.ctx, 12*time.Second)
		st, sess, err := h.openStream(openCtx, dst)
		cancel()
		if err != nil {
			return
		}
		defer st.Close()
		finished := make(chan struct{})
		defer close(finished)
		go func() {
			select {
			case <-h.ctx.Done():
			case <-sess.Closed():
			case <-finished:
				return
			}
			_ = conn.Close()
		}()

		h.traffic.active.Add(1)
		defer h.traffic.active.Add(-1)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			n, _ := io.Copy(st, conn)
			h.traffic.txBytes.Add(uint64(n))
			_ = st.CloseWrite()
		}()
		go func() {
			defer wg.Done()
			n, _ := io.Copy(conn, st)
			h.traffic.rxBytes.Add(uint64(n))
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		wg.Wait()
	}()
}

func (h *tunTransportHandler) HandleUDP(conn adapter.UDPConn) {
	go func() {
		defer conn.Close()
		id := conn.ID()
		dstIP := id.LocalAddress.String()
		if isLocalOrPrivateIP(dstIP) || isIPv6Dest(dstIP) {
			return
		}
		dstPort := id.LocalPort
		dst := net.JoinHostPort(dstIP, strconv.Itoa(int(dstPort)))

		// Drop QUIC (UDP/443) so mobile browsers/apps fall back cleanly to fast TCP over MIRAGE streams.
		if dstPort == 443 {
			return
		}

		// Route DNS (UDP/53) reliably as DNS-over-TCP (RFC 1035) over MIRAGE streams -> zero DNS leaks,
		// 100% concurrent request/response matching!
		if dstPort == 53 {
			h.handleDNSOverTCP(conn, dst)
			return
		}

		// General UDP datagrams routed via MIRAGE SCL SendDatagram/OnDatagram.
		h.traffic.udpMu.Lock()
		h.traffic.udpPeers[dst] = conn
		h.traffic.udpMu.Unlock()
		defer func() {
			h.traffic.udpMu.Lock()
			if h.traffic.udpPeers[dst] == conn {
				delete(h.traffic.udpPeers, dst)
			}
			h.traffic.udpMu.Unlock()
		}()

		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, err := conn.Read(buf)
			if err != nil || n <= 0 {
				return
			}
			h.traffic.txBytes.Add(uint64(n))
			qCtx, cancel := context.WithTimeout(h.ctx, 6*time.Second)
			sess, err := h.cli.WaitSession(qCtx, nil)
			cancel()
			if err != nil {
				continue
			}
			if err := sess.SendDatagram(dst, buf[:n]); err != nil && !errors.Is(err, session.ErrSessionClosed) {
				return
			}
		}
	}()
}

func (h *tunTransportHandler) handleDNSOverTCP(conn adapter.UDPConn, dst string) {
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
		n, err := conn.Read(buf)
		if err != nil || n <= 0 {
			return
		}
		query := buf[:n]
		h.traffic.txBytes.Add(uint64(n))

		// IPv6 leak protection: answer AAAA locally with NODATA so apps only use IPv4 via MIRAGE.
		if resp, ok := routing.SynthesizeEmptyAAAA(query); ok {
			h.traffic.rxBytes.Add(uint64(len(resp)))
			_, _ = conn.Write(resp)
			continue
		}

		qCtx, cancel := context.WithTimeout(h.ctx, 6*time.Second)
		resp, err := h.queryDNSOverTCP(qCtx, query, dst)
		cancel()
		if err == nil {
			h.traffic.rxBytes.Add(uint64(len(resp)))
			_, _ = conn.Write(resp)
		}
	}
}

func (h *tunTransportHandler) queryDNSOverTCP(ctx context.Context, query []byte, dst string) ([]byte, error) {
	st, _, err := h.openStream(ctx, dst)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	defer stop()

	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(query)))
	if _, err := st.Write(header[:]); err != nil {
		return nil, err
	}
	if _, err := st.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(st, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n == 0 || n > 4096 {
		return nil, fmt.Errorf("invalid DNS response size %d", n)
	}
	resp := make([]byte, n)
	_, err = io.ReadFull(st, resp)
	return resp, err
}

// detachEngineLocked invalidates callbacks immediately and returns cleanup that
// may block while the netstack drains. Never wait for it with engine.mu held.
func detachEngineLocked() func() {
	engine.generation++
	if engine.cancel != nil {
		engine.cancel()
	}
	netStack, dev, sess := engine.netStack, engine.dev, engine.sess
	engine.cancel, engine.netStack, engine.dev, engine.sess, engine.cli = nil, nil, nil, nil, nil
	engine.running = false
	engine.probePending = false
	engine.state = "disconnected"
	return func() {
		if sess != nil {
			_ = sess.Close()
		}
		if netStack != nil {
			netStack.Close()
			netStack.Wait()
		}
		if dev != nil {
			dev.Close()
		}
	}
}

//export MirageGoStart
func MirageGoStart(tunFd C.int, linkCStr *C.char, modeOverrideCStr *C.char) *C.char {
	linkOrJSON := C.GoString(linkCStr)
	modeOverride := strings.TrimSpace(C.GoString(modeOverrideCStr))

	cfg, name, err := sharelink.Decode(linkOrJSON)
	if err != nil {
		return C.CString("Ошибка ссылки: " + err.Error())
	}

	// Optional one-tap carrier mode switch on Android UI (tls-mimic:2083 <-> h2:2096).
	if modeOverride == "h2" {
		cfg.CarrierMode = "h2"
		cfg.AutoProbeThreshold = false
		if cfg.H2MaxBytesPerConn <= 0 {
			cfg.H2MaxBytesPerConn = 12500
		}
		if strings.HasSuffix(cfg.ServerAddr, ":2083") {
			cfg.ServerAddr = strings.TrimSuffix(cfg.ServerAddr, ":2083") + ":2096"
		}
	} else if modeOverride == "tls-mimic" {
		cfg.CarrierMode = "tls-mimic"
		cfg.AutoProbeThreshold = true
		if strings.HasSuffix(cfg.ServerAddr, ":2096") {
			cfg.ServerAddr = strings.TrimSuffix(cfg.ServerAddr, ":2096") + ":2083"
		}
	}
	if cfg.Workers < 6 {
		cfg.Workers = 6
	}
	if cfg.AutoProbeThreshold {
		cfg.BackgroundProbe = true
	}

	engine.mu.Lock()
	cleanup := detachEngineLocked()
	gen := engine.generation
	ctx, cancel := context.WithCancel(context.Background())
	engine.cancel = cancel
	engine.logs.Clear()
	traffic := &tunnelTraffic{udpPeers: make(map[string]adapter.UDPConn)}
	engine.traffic = traffic
	engine.state = "connecting"
	engine.server = cfg.ServerAddr
	engine.mode = cfg.CarrierMode
	engine.profileName = name
	engine.probePending = cfg.AutoProbeThreshold && (cfg.CarrierMode == "tls-mimic" || cfg.CarrierMode == "sub16k-http" || cfg.CarrierMode == "auto" || cfg.CarrierMode == "")
	engine.mu.Unlock()
	cleanup()

	started := false
	defer func() {
		if started {
			return
		}
		engine.mu.Lock()
		var cleanup func()
		if engine.generation == gen {
			cleanup = detachEngineLocked()
			engine.state = "error"
		}
		engine.mu.Unlock()
		if cleanup != nil {
			cleanup()
		}
	}()

	logger := log.New(engine.logs, "", log.Ltime)
	logger.Printf("Connecting to %s (%s, SNI=%s)...", cfg.ServerAddr, cfg.CarrierMode, cfg.DecoyHost)

	cli, err := proxy.NewClient(cfg, logger)
	if err != nil {
		return C.CString("Ошибка инициализации клиента: " + err.Error())
	}
	// Fast mobile-tuned probe config so background probe finishes cleanly in ~1-3s!
	cli.ProbeConfig = &probe.Config{
		MinBytes:       4096,
		MaxBytes:       65536,
		Precision:      4096,
		SafetyMargin:   0.20,
		RetriesPerStep: 1,
		StallTimeout:   1200 * time.Millisecond,
		MaxTrialTime:   5 * time.Second,
	}

	// D1: Hot-swap Android TUN session transparently upon idle TTL expiry or server restart!
	cli.OnSessionChanged = func(newSess *session.Session) {
		if newSess == nil {
			return
		}
		newSess.SetOnDatagram(func(target string, payload []byte) {
			engine.mu.Lock()
			if engine.generation != gen || engine.sess != newSess {
				engine.mu.Unlock()
				return
			}
			traffic.udpMu.RLock()
			c := traffic.udpPeers[target]
			traffic.udpMu.RUnlock()
			engine.mu.Unlock()
			if c != nil {
				traffic.rxBytes.Add(uint64(len(payload)))
				_, _ = c.Write(payload)
			}
		})
		engine.mu.Lock()
		if engine.generation == gen && ctx.Err() == nil {
			engine.sess = newSess
		}
		engine.mu.Unlock()
	}

	sess, err := cli.Connect(ctx)
	if err != nil {
		cancel()
		logger.Printf("Connect failed: %v", err)
		return C.CString("Не удалось подключиться: " + err.Error())
	}

	// Duplicate Android TUN fd so Go owns an independent descriptor (no double-close with Kotlin ParcelFileDescriptor).
	dupFd, err := syscall.Dup(int(tunFd))
	if err != nil {
		cancel()
		_ = sess.Close()
		return C.CString("Ошибка dup(tunFd): " + err.Error())
	}

	dev, err := fdbased.Open(strconv.Itoa(dupFd), 1500, 0)
	if err != nil {
		_ = syscall.Close(dupFd)
		cancel()
		_ = sess.Close()
		return C.CString("Ошибка открытия TUN: " + err.Error())
	}

	handler := &tunTransportHandler{ctx: ctx, traffic: traffic, cli: cli}
	netStack, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: handler,
	})
	if err != nil {
		dev.Close()
		cancel()
		_ = sess.Close()
		return C.CString("Ошибка L3 netstack: " + err.Error())
	}

	engine.mu.Lock()
	if engine.generation != gen || ctx.Err() != nil {
		engine.mu.Unlock()
		cancel()
		_ = sess.Close()
		netStack.Close()
		netStack.Wait()
		dev.Close()
		return C.CString("Запуск VPN отменён")
	}
	started = true
	engine.running = true
	engine.state = "connected"
	engine.cancel = cancel
	engine.cli = cli
	engine.dev = dev
	engine.netStack = netStack
	engine.startedAt = time.Now()
	engine.mu.Unlock()

	logger.Printf("VPN connected! PQ session %x active (multiUser=%v)", sess.ID[:4], cli.Pub.HasUserCreds)
	return C.CString("")
}

//export MirageGoStop
func MirageGoStop() {
	engine.mu.Lock()
	cleanup := detachEngineLocked()
	engine.mu.Unlock()
	cleanup()
}

//export MirageGoGetStatus
func MirageGoGetStatus() *C.char {
	engine.mu.Lock()
	uptimeSec := int64(0)
	if engine.running && !engine.startedAt.IsZero() {
		uptimeSec = int64(time.Since(engine.startedAt).Seconds())
	}
	state := engine.state
	if engine.running && engine.sess != nil {
		select {
		case <-engine.sess.Closed():
			state = "reconnecting"
		default:
		}
	}
	probeInfo := ""
	if engine.probePending {
		probeInfo = "Калибровка…"
	}
	if engine.cli != nil {
		probeResult := engine.cli.ProbeSnapshot()
		if probeResult.ProbesExecuted > 0 {
			probeInfo = probeResult.Summary()
		}
	}
	var tx, rx uint64
	var active int64
	if traffic := engine.traffic; traffic != nil {
		tx, rx, active = traffic.txBytes.Load(), traffic.rxBytes.Load(), traffic.active.Load()
	}
	dto := map[string]any{
		"connected":    engine.running,
		"state":        state,
		"server":       engine.server,
		"mode":         engine.mode,
		"profile_name": engine.profileName,
		"probe_info":   probeInfo,
		"tx_bytes":     tx,
		"rx_bytes":     rx,
		"active_conns": active,
		"uptime_sec":   uptimeSec,
		"logs":         engine.logs.Snapshot(),
	}
	engine.mu.Unlock()
	b, _ := json.Marshal(dto)
	return C.CString(string(b))
}

//export MirageGoParseLink
func MirageGoParseLink(linkCStr *C.char) *C.char {
	cfg, name, err := sharelink.Decode(C.GoString(linkCStr))
	if err != nil {
		b, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
		return C.CString(string(b))
	}
	b, _ := json.Marshal(map[string]any{
		"ok":           true,
		"name":         name,
		"server_addr":  cfg.ServerAddr,
		"carrier_mode": cfg.CarrierMode,
		"decoy_host":   cfg.DecoyHost,
		"multi_user":   cfg.UserIDHex != "" && cfg.UserSecret != "",
	})
	return C.CString(string(b))
}

type streamNetConn struct {
	*session.Stream
}

func (s *streamNetConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 19, 0, 2), Port: 0}
}
func (s *streamNetConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 0} }
func (s *streamNetConn) SetDeadline(t time.Time) error      { return nil }
func (s *streamNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (s *streamNetConn) SetWriteDeadline(t time.Time) error { return nil }

//export MirageGoCheckIP
func MirageGoCheckIP() *C.char {
	engine.mu.Lock()
	sess := engine.sess
	running := engine.running
	engine.mu.Unlock()

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
	}
	viaVPN := false
	if running && sess != nil {
		viaVPN = true
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			cur := engine.currentSession()
			if cur == nil {
				return nil, fmt.Errorf("vpn session closed")
			}
			st, err := cur.OpenStream(ctx, addr)
			if err != nil {
				if next := engine.currentSession(); next != nil && next != cur {
					st, err = next.OpenStream(ctx, addr)
				}
			}
			if err != nil {
				return nil, err
			}
			return &streamNetConn{Stream: st}, nil
		}
	}

	cli := &http.Client{Transport: tr, Timeout: 12 * time.Second}
	start := time.Now()
	resp, err := cli.Get("https://ipinfo.io/json")
	if err != nil {
		b, _ := json.Marshal(map[string]any{
			"ok":      false,
			"via_vpn": viaVPN,
			"error":   err.Error(),
		})
		return C.CString(string(b))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	rttMs := time.Since(start).Milliseconds()

	var info struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Country string `json:"country"`
		Org     string `json:"org"`
	}
	_ = json.Unmarshal(body, &info)
	if info.IP == "" {
		b, _ := json.Marshal(map[string]any{
			"ok":      false,
			"via_vpn": viaVPN,
			"error":   fmt.Sprintf("HTTP %d", resp.StatusCode),
		})
		return C.CString(string(b))
	}
	b, _ := json.Marshal(map[string]any{
		"ok":      true,
		"via_vpn": viaVPN,
		"ip":      info.IP,
		"city":    info.City,
		"country": info.Country,
		"org":     info.Org,
		"rtt_ms":  rttMs,
	})
	return C.CString(string(b))
}

func main() {}
