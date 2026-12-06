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

// TSPUConfig configures the adversarial regression test harness simulating DPI/TSPU enforcement.
// NOTE: This is a local adversarial harness for reproducible testing — NOT a substitute for live ISP field testing.
type TSPUConfig struct {
	// 1. Saturation Point Blackhole: silently drops all bytes on ANY single TCP socket after N bytes (default 16,384B).
	Enable16KBSaturation bool
	SaturationBytes      int64

	// 2. Full-Stream & Sliding-Window (256B) High-Entropy Blocker: inspects ENTIRE connection payloads (not just first 48B!).
	EnableHighEntropyBlock bool

	// 3. Legacy VPN Signature Blocker: drops WireGuard (148B/92B) and OpenVPN (0x38).
	EnableSignatureBlock bool

	// 4. UDP/QUIC Blackhole: drops 100% of UDP packets.
	EnableUDPBlackhole bool

	// 5. Realistic WAN RTT injection (e.g. 60ms = 30ms each way, Russia <-> Europe).
	SimulatedRTT time.Duration

	// 5b. Slow-link throttling (per-4KB pacing delay WITHOUT blackhole) to test slow mobile links!
	ThrottlePer4KB time.Duration

	// 6. Capture HTTP POST bodies for cross-request session correlation auditing!
	CaptureBodiesForAudit bool
}

func StrictTSPUConfig() TSPUConfig {
	return TSPUConfig{
		Enable16KBSaturation:   true,
		SaturationBytes:        16384,
		EnableHighEntropyBlock: true,
		EnableSignatureBlock:   true,
		EnableUDPBlackhole:     false,
		CaptureBodiesForAudit:  true,
	}
}

// CorrelationReport measures whether a passive DPI can link separate HTTP requests into one VPN session.
type CorrelationReport struct {
	SampledBodies       int
	MaxCommonPrefix     int
	CorrelatedPairs8B   int // Pairs sharing >= 8 identical leading bytes (in v1 this was 100% of pairs!)
	WorstBodyShannon    float64
	LowestPrintablePct  float64
	Linkable            bool
}

// TSPUStats records exact DPI enforcement counters across all inspected connections.
type TSPUStats struct {
	TotalTCPConnections uint64
	MaxBytesOnAnySocket uint64
	TotalBytesInspected uint64
	Saturation16KBDrops uint64
	HighEntropyBlocks   uint64
	SignatureBlocks     uint64
	UDPPacketsDropped   uint64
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

	auditMu          sync.Mutex
	capturedRequests [][]byte
	capturedBodies   [][]byte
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

// CapturedRawRequests returns raw wire client requests (useful for active replay probing!).
func (t *TSPUSimulator) CapturedRawRequests() [][]byte {
	t.auditMu.Lock()
	defer t.auditMu.Unlock()
	out := make([][]byte, len(t.capturedRequests))
	copy(out, t.capturedRequests)
	return out
}

// AuditCrossRequestCorrelation analyzes ALL captured HTTP POST bodies for shared prefixes & full-body entropy.
func (t *TSPUSimulator) AuditCrossRequestCorrelation() CorrelationReport {
	t.auditMu.Lock()
	bodies := make([][]byte, len(t.capturedBodies))
	copy(bodies, t.capturedBodies)
	t.auditMu.Unlock()

	rep := CorrelationReport{
		SampledBodies:      len(bodies),
		LowestPrintablePct: 100.0,
	}
	for _, b := range bodies {
		st := entropy.Analyze(b)
		if st.MaxWindowShannon > rep.WorstBodyShannon {
			rep.WorstBodyShannon = st.MaxWindowShannon
		}
		if pct := st.PrintableRatio * 100; pct < rep.LowestPrintablePct {
			rep.LowestPrintablePct = pct
		}
	}

	limit := len(bodies)
	if limit > 80 {
		limit = 80
	}
	for i := 0; i < limit; i++ {
		for j := i + 1; j < limit; j++ {
			lcp := commonPrefixLen(bodies[i], bodies[j])
			if lcp > rep.MaxCommonPrefix {
				rep.MaxCommonPrefix = lcp
			}
			if lcp >= 8 {
				rep.CorrelatedPairs8B++
			}
		}
	}
	// If >= 8 leading bytes match between requests, passive DPI can trivially link the session!
	rep.Linkable = rep.CorrelatedPairs8B > 0
	return rep
}

func commonPrefixLen(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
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
	if (len(b) == 148 && bytes.HasPrefix(b, []byte{0x01, 0x00, 0x00, 0x00})) ||
		(len(b) == 92 && bytes.HasPrefix(b, []byte{0x02, 0x00, 0x00, 0x00})) {
		return true
	}
	if len(b) >= 3 && b[2] == 0x38 {
		plen := int(binary.BigEndian.Uint16(b[:2]))
		if plen >= 14 && plen <= 200 {
			return true
		}
	}
	if b[0] == 0x38 && len(b) >= 14 && len(b) <= 100 {
		return true
	}
	return false
}

func (t *TSPUSimulator) inspectTCPConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	t.totalConns.Add(1)

	oneWay := t.Config.SimulatedRTT / 2
	if oneWay > 0 {
		// Simulate TCP SYN + SYN-ACK RTT penalty on every newly opened TCP connection!
		time.Sleep(t.Config.SimulatedRTT)
	}

	upstream, err := net.DialTimeout("tcp", t.Upstream, 4*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	var sockBytes atomic.Int64
	var blackholed atomic.Bool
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

	var clientStreamBuf bytes.Buffer
	var streamMu sync.Mutex

	relay := func(dst, src net.Conn, isClientToServer bool) {
		buf := make([]byte, 4096)
		sigChecked := false
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if oneWay > 0 {
					time.Sleep(oneWay)
				}
				if t.Config.ThrottlePer4KB > 0 {
					delay := time.Duration(int64(t.Config.ThrottlePer4KB) * int64(n) / 4096)
					if delay < t.Config.ThrottlePer4KB/4 {
						delay = t.Config.ThrottlePer4KB / 4
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(delay):
					}
				}
				if isClientToServer {
					streamMu.Lock()
					if clientStreamBuf.Len() < 32768 {
						clientStreamBuf.Write(chunk)
					}
					fullSoFar := append([]byte(nil), clientStreamBuf.Bytes()...)
					streamMu.Unlock()

					if !sigChecked && (len(fullSoFar) >= 48 || rErr != nil) {
						sigChecked = true
						if t.Config.EnableSignatureBlock && hasLegacyVPNSignature(fullSoFar) {
							t.sigBlocks.Add(1)
							rstTriggered.Store(true)
							if tc, ok := client.(*net.TCPConn); ok {
								_ = tc.SetLinger(0)
							}
							_ = client.Close()
							_ = upstream.Close()
							return
						}
					}

					// FULL-STREAM + 256B SLIDING WINDOW entropy inspection (NOT limited to first 48 bytes!).
					if t.Config.EnableHighEntropyBlock && len(fullSoFar) >= 48 {
						st := entropy.Analyze(fullSoFar)
						if st.TriggersEntropyDPI {
							t.entropyBlocks.Add(1)
							rstTriggered.Store(true)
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
					// Real Russian TSPU 16KB behavior: SILENT BLACKHOLE until client timeout.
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
				if isClientToServer && t.Config.CaptureBodiesForAudit {
					streamMu.Lock()
					raw := append([]byte(nil), clientStreamBuf.Bytes()...)
					streamMu.Unlock()
					t.recordAuditSample(raw)
				}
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

func (t *TSPUSimulator) recordAuditSample(raw []byte) {
	if len(raw) == 0 {
		return
	}
	t.auditMu.Lock()
	defer t.auditMu.Unlock()
	if len(t.capturedRequests) < 32 {
		t.capturedRequests = append(t.capturedRequests, raw)
	}
	if bytes.HasPrefix(raw, []byte("POST ")) {
		if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx > 0 {
			body := raw[idx+4:]
			if len(body) >= 32 && len(t.capturedBodies) < 200 {
				t.capturedBodies = append(t.capturedBodies, body)
			}
		}
	}
}

// ActiveProbeResult strictly enforces nginx-parity active probing criteria (would FAIL MIRAGE v1!).
type ActiveProbeResult struct {
	RootGETStatus       int  // MUST be 200
	UnknownGETStatus    int  // MUST be 404 (not 200!)
	PlainPOSTStatus     int  // MUST be 405
	ForgedCookieStatus  int  // MUST equal PlainPOSTStatus (zero oracle!)
	GarbageStatusLine   string // MUST be "HTTP/1.1 400 Bad Request" (NEVER 200 OK!)
	ReplayProbeStatus   int  // Replaying captured client request MUST NOT return 200!
	DetectedAsVPN       bool
}

// RunActiveProbe simulates a strict censor active-probing scanner against targetAddr.
func RunActiveProbe(targetAddr string, capturedRealRequest []byte) ActiveProbeResult {
	res := ActiveProbeResult{}
	client := &http.Client{
		Timeout:   4 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}

	// Probe 1: GET / -> 200 OK
	if resp, err := client.Get("http://" + targetAddr + "/"); err == nil {
		res.RootGETStatus = resp.StatusCode
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	// Probe 2: GET /random-unknown-path -> MUST be 404 Not Found!
	if resp, err := client.Get("http://" + targetAddr + "/probe-not-found-74912"); err == nil {
		res.UnknownGETStatus = resp.StatusCode
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	// Probe 3: POST without Cookie vs POST with forged Cookie -> MUST match identically (405)!
	if req, err := http.NewRequest("POST", "http://"+targetAddr+"/api/v2/telemetry/events", strings.NewReader(`{"a":1}`)); err == nil {
		if resp, dErr := client.Do(req); dErr == nil {
			res.PlainPOSTStatus = resp.StatusCode
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
	}
	if req, err := http.NewRequest("POST", "http://"+targetAddr+"/api/v2/telemetry/events", strings.NewReader(`{"a":1}`)); err == nil {
		req.Header.Set("Cookie", "_ga=AAAAAAAAAAAAAAAA; _gid=BBBBBBBBBBBBBBBB")
		if resp, dErr := client.Do(req); dErr == nil {
			res.ForgedCookieStatus = resp.StatusCode
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
	}

	// Probe 4: Raw binary garbage -> MUST receive HTTP 400 Bad Request (real nginx behavior)!
	if conn, err := net.DialTimeout("tcp", targetAddr, 2*time.Second); err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, '\r', '\n', '\r', '\n'})
		rawResp, _ := io.ReadAll(conn)
		_ = conn.Close()
		if idx := bytes.Index(rawResp, []byte("\r\n")); idx > 0 {
			res.GarbageStatusLine = string(rawResp[:idx])
		}
	}

	// Probe 5: Replay a real intercepted client HTTP request -> ReplayCache MUST reject and return 405!
	if len(capturedRealRequest) > 0 {
		if conn, err := net.DialTimeout("tcp", targetAddr, 2*time.Second); err == nil {
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write(capturedRealRequest)
			rawResp, _ := io.ReadAll(conn)
			_ = conn.Close()
			if strings.HasPrefix(string(rawResp), "HTTP/1.1 405") {
				res.ReplayProbeStatus = 405
			} else if strings.HasPrefix(string(rawResp), "HTTP/1.1 200") {
				res.ReplayProbeStatus = 200
			} else if strings.HasPrefix(string(rawResp), "HTTP/1.1 404") {
				res.ReplayProbeStatus = 404
			}
		}
	}

	replayOK := len(capturedRealRequest) == 0 || (res.ReplayProbeStatus != 200 && res.ReplayProbeStatus != 0)
	res.DetectedAsVPN = !(res.RootGETStatus == 200 &&
		res.UnknownGETStatus == 404 &&
		res.PlainPOSTStatus == 405 &&
		res.ForgedCookieStatus == res.PlainPOSTStatus &&
		res.GarbageStatusLine == "HTTP/1.1 400 Bad Request" &&
		replayOK)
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
