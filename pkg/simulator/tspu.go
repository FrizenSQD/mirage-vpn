package simulator

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mirage-vpn/mirage/pkg/entropy"
)

// TSPUConfig configures the 6 adversarial Russian TSPU/DPI enforcement modules.
type TSPUConfig struct {
	// 1. Saturation Point Blackhole: silently drops all further bytes on ANY single TCP socket after N bytes (default 16,384B).
	Enable16KBSaturation bool
	SaturationBytes      int64

	// 2. High-Entropy Fully-Encrypted Flow Blocker (USENIX'23 / TSPU heuristic): resets non-TLS/HTTP flows with H > 7.1 bits/byte.
	EnableHighEntropyBlock bool

	// 3. Legacy VPN Signature Blocker: drops WireGuard (148B 0x01000000), OpenVPN (0x38), raw SOCKS5 (0x05).
	EnableSignatureBlock bool

	// 4. UDP/QUIC Blackhole: drops 100% of UDP traffic (testing AutoCircular evacuation).
	EnableUDPBlackhole bool
}

func StrictTSPUConfig() TSPUConfig {
	return TSPUConfig{
		Enable16KBSaturation:   true,
		SaturationBytes:        16384, // Real-world 16 KB Russian TSPU threshold!
		EnableHighEntropyBlock: true,
		EnableSignatureBlock:   true,
		EnableUDPBlackhole:     false,
	}
}

// TSPUStats records exact DPI enforcement counters across all inspected connections.
type TSPUStats struct {
	TotalTCPConnections   uint64
	MaxBytesOnAnySocket   uint64
	TotalBytesInspected   uint64
	Saturation16KBDrops   uint64
	HighEntropyBlocks     uint64
	SignatureBlocks       uint64
	UDPPacketsDropped     uint64
}

// TSPUSimulator acts as an in-path adversarial DPI middlebox between client and server.
type TSPUSimulator struct {
	Config   TSPUConfig
	Upstream string

	totalConns    atomic.Uint64
	maxSockBytes  atomic.Uint64
	totalBytes    atomic.Uint64
	sat16KBDrops  atomic.Uint64
	entropyBlocks atomic.Uint64
	sigBlocks     atomic.Uint64
	udpDrops      atomic.Uint64
}

func NewTSPUSimulator(upstream string, cfg TSPUConfig) *TSPUSimulator {
	if cfg.SaturationBytes <= 0 {
		cfg.SaturationBytes = 16384
	}
	return &TSPUSimulator{
		Config:   cfg,
		Upstream: upstream,
	}
}

func (t *TSPUSimulator) Stats() TSPUStats {
	return TSPUStats{
		TotalTCPConnections: t.totalConns.Load(),
		MaxBytesOnAnySocket: t.maxSockBytes.Load(),
		TotalBytesInspected: t.totalBytes.Load(),
		Saturation16KBDrops: t.sat16KBDrops.Load(),
		HighEntropyBlocks:   t.entropyBlocks.Load(),
		SignatureBlocks:     t.sigBlocks.Load(),
		UDPPacketsDropped:   t.udpDrops.Load(),
	}
}

func (t *TSPUSimulator) ServeTCP(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go t.inspectTCPConn(ctx, c)
	}
}

// ServeUDPBlackhole absorbs and drops every UDP packet when EnableUDPBlackhole is enabled.
func (t *TSPUSimulator) ServeUDPBlackhole(ctx context.Context, conn *net.UDPConn) error {
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	buf := make([]byte, 65535)
	for {
		_, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return nil
		}
		if t.Config.EnableUDPBlackhole {
			t.udpDrops.Add(1)
		}
	}
}

func hasLegacyVPNSignature(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	// WireGuard Handshake Initiation (148B starting with 0x01 0x00 0x00 0x00) or Response (92B 0x02 0x00 0x00 0x00)
	if (len(b) == 148 && bytes.HasPrefix(b, []byte{0x01, 0x00, 0x00, 0x00})) ||
		(len(b) == 92 && bytes.HasPrefix(b, []byte{0x02, 0x00, 0x00, 0x00})) {
		return true
	}
	// OpenVPN TCP (2B length + P_CONTROL_HARD_RESET_CLIENT_V2 0x38)
	if len(b) >= 3 && b[2] == 0x38 {
		plen := int(binary.BigEndian.Uint16(b[:2]))
		if plen >= 14 && plen <= 200 {
			return true
		}
	}
	// Raw OpenVPN UDP
	if b[0] == 0x38 && len(b) >= 14 && len(b) <= 100 {
		return true
	}
	return false
}

func (t *TSPUSimulator) inspectTCPConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	t.totalConns.Add(1)

	upstream, err := net.DialTimeout("tcp", t.Upstream, 4*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	var sockBytes atomic.Int64
	var blackholed atomic.Bool
	var inspectedFirst atomic.Bool
	var rstTriggered atomic.Bool

	recordBytes := func(n int) {
		cur := sockBytes.Add(int64(n))
		t.totalBytes.Add(uint64(n))
		for {
			prev := t.maxSockBytes.Load()
			if uint64(cur) <= prev {
				break
			}
			if t.maxSockBytes.CompareAndSwap(prev, uint64(cur)) {
				break
			}
		}
		if t.Config.Enable16KBSaturation && cur > t.Config.SaturationBytes {
			if !blackholed.Swap(true) {
				t.sat16KBDrops.Add(1)
			}
		}
	}

	inspectInitial := func(chunk []byte) bool {
		if inspectedFirst.Swap(true) {
			return true
		}
		if t.Config.EnableSignatureBlock && hasLegacyVPNSignature(chunk) {
			t.sigBlocks.Add(1)
			rstTriggered.Store(true)
			return false
		}
		if t.Config.EnableHighEntropyBlock {
			st := entropy.Analyze(chunk)
			if st.TriggersEntropyDPI {
				t.entropyBlocks.Add(1)
				rstTriggered.Store(true)
				return false
			}
		}
		return true
	}

	relay := func(dst, src net.Conn, checkFirst bool) {
		buf := make([]byte, 4096)
		// Aggregate small split segments up to 64B only for raw high-entropy/signature checks if needed.
		var firstAcc []byte
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if checkFirst && !inspectedFirst.Load() {
					firstAcc = append(firstAcc, chunk...)
					if len(firstAcc) >= 48 || rErr != nil {
						if !inspectInitial(firstAcc) {
							// Simulate abrupt DPI TCP RST!
							if tc, ok := client.(*net.TCPConn); ok {
								_ = tc.SetLinger(0)
							}
							_ = client.Close()
							_ = upstream.Close()
							return
						}
					}
				}
				recordBytes(n)
				if blackholed.Load() {
					// Real Russian TSPU 16KB behavior: SILENT BLACKHOLE (no RST, no FIN, packets vanish until client timeout!).
					select {
					case <-ctx.Done():
						return
					case <-time.After(10 * time.Second):
						return
					}
				}
				if _, wErr := dst.Write(chunk); wErr != nil {
					return
				}
			}
			if rErr != nil {
				if !rstTriggered.Load() && !blackholed.Load() {
					if tc, ok := dst.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		relay(upstream, client, true)
	}()
	go func() {
		defer wg.Done()
		relay(client, upstream, false)
	}()
	wg.Wait()
}

// ActiveProbeResult summarizes what a TSPU active prober observes when interrogating a server.
type ActiveProbeResult struct {
	PlainHTTPStatus     int
	PlainHTTPLooksWeb   bool
	ForgedCookieLooksWeb bool
	RawGarbageResetClean bool
	DetectedAsVPN       bool
}

// RunActiveProbe simulates a censor's active probing scanner against targetAddr.
func RunActiveProbe(targetAddr string) ActiveProbeResult {
	res := ActiveProbeResult{}
	client := &http.Client{Timeout: 3 * time.Second}

	// Probe 1: Normal browser HTTP GET.
	if resp, err := client.Get("http://" + targetAddr + "/"); err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		res.PlainHTTPStatus = resp.StatusCode
		res.PlainHTTPLooksWeb = resp.StatusCode == 200 && strings.Contains(string(body), "<html")
	}

	// Probe 2: Forged Cookie POST (simulating heuristic proxy probe).
	req, _ := http.NewRequest("POST", "http://"+targetAddr+"/api/v2/telemetry/events", strings.NewReader(`{"probe":true}`))
	req.Header.Set("Cookie", "_ga=AAAAAAAAAAAAAAAA; _gid=BBBBBBBBBBBBBBBB")
	if resp, err := client.Do(req); err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		res.ForgedCookieLooksWeb = resp.StatusCode == 200 && strings.Contains(string(body), "<html")
	}

	// Probe 3: Raw garbage bytes (simulating nmap / protocol scanner).
	if conn, err := net.DialTimeout("tcp", targetAddr, 2*time.Second); err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04})
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		_ = conn.Close()
		// Server responding with standard HTTP decoy or closing cleanly reveals zero VPN oracle.
		res.RawGarbageResetClean = (n == 0) || strings.Contains(string(buf[:n]), "HTTP/1.1")
	}

	res.DetectedAsVPN = !(res.PlainHTTPLooksWeb && res.ForgedCookieLooksWeb && res.RawGarbageResetClean)
	return res
}

// BaselineLongTCPTest proves that a standard long-lived VPN TCP stream dies at 16KB behind TSPUSimulator.
func BaselineLongTCPTest(tspuAddr string, transferBytes int) (transferred int, err error) {
	conn, err := net.DialTimeout("tcp", tspuAddr, 2*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))

	// Valid TLS-like prefix to bypass entropy check, isolating the 16KB saturation drop!
	buf := bytes.Repeat([]byte("GET /stream HTTP/1.1\r\nHost: vps.example.com\r\n\r\n"), transferBytes/47+1)[:transferBytes]
	go func() {
		_, _ = conn.Write(buf)
	}()

	got := make([]byte, 4096)
	for transferred < transferBytes {
		n, rErr := conn.Read(got)
		transferred += n
		if rErr != nil {
			return transferred, fmt.Errorf("stalled after %d bytes: %w", transferred, rErr)
		}
	}
	return transferred, nil
}
