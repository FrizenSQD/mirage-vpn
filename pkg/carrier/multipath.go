package carrier

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

// BlindRelay is a disposable entry relay that holds NO decryption keys and cannot read payload or SessionID.
// Operational note: a relay still observes client source IP and connection timing (NOT zero-knowledge at L3/L4),
// and in TLS modes the SNI should match a domain/certificate bound to the relay/CDN to avoid IP<->SNI mismatch.
type BlindRelay struct {
	ExitAddr        string
	ConnectionsSeen atomic.Uint64
}

func NewBlindRelay(exitAddr string) *BlindRelay {
	return &BlindRelay{ExitAddr: exitAddr}
}

func (r *BlindRelay) Serve(ctx context.Context, ln net.Listener) error {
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
		r.ConnectionsSeen.Add(1)
		go r.forward(c)
	}
}

func (r *BlindRelay) forward(in net.Conn) {
	defer in.Close()
	out, err := net.DialTimeout("tcp", r.ExitAddr, 4*time.Second)
	if err != nil {
		return
	}
	defer out.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(out, in)
		if tc, ok := out.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(in, out)
		if tc, ok := in.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// RelayEndpoint represents one disposable entry node in a multi-ASN relay pool.
type RelayEndpoint struct {
	Addr      string
	DecoyHost string

	mu           sync.Mutex
	failures     int
	cooldownTilt time.Time
	usedCount    atomic.Uint64
}

func (re *RelayEndpoint) healthy(now time.Time) bool {
	re.mu.Lock()
	defer re.mu.Unlock()
	return re.cooldownTilt.IsZero() || now.After(re.cooldownTilt)
}

func (re *RelayEndpoint) markFailure(now time.Time) {
	re.mu.Lock()
	re.failures++
	// Circuit breaker: back off dead/blocked relay immediately so traffic shifts cleanly to healthy relays!
	backoff := time.Duration(re.failures) * 2 * time.Second
	if backoff > 30*time.Second {
		backoff = 30 * time.Second
	}
	re.cooldownTilt = now.Add(backoff)
	re.mu.Unlock()
}

func (re *RelayEndpoint) markSuccess() {
	re.mu.Lock()
	re.failures = 0
	re.cooldownTilt = time.Time{}
	re.mu.Unlock()
}

func (re *RelayEndpoint) UsedCount() uint64 {
	return re.usedCount.Load()
}

// MultiPathClient stripes a single logical Turbo-Tunnel SCL session across N disposable relays in different ASNs,
// using realistic multimodal CDN byte budgets (shaper.CDNTrafficSampler) and automatic circuit-breaker failover:
//   - Connection rate per IP drops by factor N.
//   - Killing/blocking any relay mid-transfer causes ZERO dropped user streams!
//   - Supports live migration (ReplaceRelays) when server ProbeSentinel sends FrameMigrateHint!
type MultiPathClient struct {
	mu               sync.RWMutex
	relays           []*RelayEndpoint
	rrIdx            atomic.Uint64
	Pub              *mcrypto.PublicBundle
	Sampler          *shaper.CDNTrafficSampler
	base             *Sub16KHTTPClient
	OnSessionExpired func(expired *session.Session)
}

func NewMultiPathClient(endpoints []RelayEndpoint, pub *mcrypto.PublicBundle, safeCeiling int, circular *desync.AutoCircular) *MultiPathClient {
	ptrs := make([]*RelayEndpoint, len(endpoints))
	for i := range endpoints {
		ptrs[i] = &RelayEndpoint{
			Addr:      endpoints[i].Addr,
			DecoyHost: endpoints[i].DecoyHost,
		}
	}
	firstAddr := ""
	firstHost := "cdn.edge-metrics.net"
	if len(ptrs) > 0 {
		firstAddr = ptrs[0].Addr
		if ptrs[0].DecoyHost != "" {
			firstHost = ptrs[0].DecoyHost
		}
	}
	return &MultiPathClient{
		relays:  ptrs,
		Pub:     pub,
		Sampler: shaper.NewCDNTrafficSampler(safeCeiling),
		base:    NewSub16KHTTPClient(firstAddr, firstHost, pub, circular),
	}
}

// ReplaceRelays seamlessly hot-swaps entry relays (e.g. upon receiving a ProbeSentinel FrameMigrateHint).
func (m *MultiPathClient) ReplaceRelays(endpoints []RelayEndpoint) {
	ptrs := make([]*RelayEndpoint, len(endpoints))
	for i := range endpoints {
		ptrs[i] = &RelayEndpoint{
			Addr:      endpoints[i].Addr,
			DecoyHost: endpoints[i].DecoyHost,
		}
	}
	m.mu.Lock()
	m.relays = ptrs
	m.mu.Unlock()
}

func (m *MultiPathClient) RelaysSnapshot() []*RelayEndpoint {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*RelayEndpoint, len(m.relays))
	copy(out, m.relays)
	return out
}

func (m *MultiPathClient) pickRelay() *RelayEndpoint {
	m.mu.RLock()
	list := m.relays
	m.mu.RUnlock()
	if len(list) == 0 {
		return nil
	}
	now := time.Now()
	start := int(m.rrIdx.Add(1) - 1)
	for i := 0; i < len(list); i++ {
		cand := list[(start+i)%len(list)]
		if cand.healthy(now) {
			return cand
		}
	}
	// All in cooldown: try round-robin anyway to detect recovery.
	return list[start%len(list)]
}

func (m *MultiPathClient) Handshake(ctx context.Context) (*session.Session, error) {
	var lastErr error
	for _, ep := range m.RelaysSnapshot() {
		cli := NewSub16KHTTPClient(ep.Addr, ep.DecoyHost, m.Pub, m.base.Circular)
		sess, err := cli.Handshake(ctx)
		if err == nil {
			ep.markSuccess()
			ep.usedCount.Add(1)
			return sess, nil
		}
		ep.markFailure(time.Now())
		lastErr = err
	}
	return nil, lastErr
}

func (m *MultiPathClient) Run(ctx context.Context, sess *session.Session, workers int) {
	if workers <= 0 {
		workers = 4
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			m.workerLoop(ctx, sess, workerID)
		}(i)
	}
	wg.Wait()
}

func (m *MultiPathClient) workerLoop(ctx context.Context, sess *session.Session, workerID int) {
	moreHint := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-sess.Closed():
			return
		default:
		}

		if !sess.HasActiveStreams() && !sess.HasPendingOutbound() && !moreHint {
			if !sess.WaitActivity(ctx, 30*time.Second) {
				continue
			}
		}

		m.mu.RLock()
		haveRelays := len(m.relays) > 0
		m.mu.RUnlock()
		if !haveRelays {
			time.Sleep(50 * time.Millisecond)
			continue
		}

		pol := sess.Policy()
		entMode := pol.Entropy
		if entMode == entropy.ModeRaw {
			entMode = entropy.ModeBalanced
		}

		// Realistic multimodal CDN connection size distribution clamped under discovered ISP ceiling!
		budget := m.Sampler.SampleBudget()
		if budget < 2200 {
			budget = 2200
		}
		expFactor := entropyExpansionFactor(entMode)
		usableWire := budget - httpHeaderEst
		if usableWire < 1200 {
			usableWire = 1200
		}
		maxRawUp := int(float64(usableWire/2) / expFactor)
		if maxRawUp < 384 {
			maxRawUp = 384
		}

		waitOut := 15 * time.Millisecond
		if workerID > 0 && !moreHint {
			waitOut = 80 * time.Millisecond
		}
		outBatch, err := sess.PopOutboundBatch(ctx, maxRawUp, waitOut)
		if err != nil {
			return
		}
		if len(outBatch) == 0 && workerID > 0 && !moreHint {
			continue
		}
		if len(outBatch) == 0 && !sess.HasActiveStreams() {
			continue
		}

		var reqBody []byte
		reqType := byte('d')
		if len(outBatch) > 0 {
			reqBody = sess.Codec().Encode(entMode, PackBatch(outBatch))
		} else {
			reqType = 'p'
		}
		maxDownWire := usableWire - len(reqBody)
		if maxDownWire < 600 {
			maxDownWire = 600
		}
		if maxDownWire > 32000 {
			maxDownWire = 32000
		}

		// Pick after the potentially blocking queue wait so a request that
		// wakes up after migration is not pinned to the old relay.
		ep := m.pickRelay()
		if ep == nil {
			continue
		}
		cli := NewSub16KHTTPClient(ep.Addr, ep.DecoyHost, m.Pub, nil)
		respBody, hasMore, _, reqErr := cli.doSingleRequest(ctx, ep.Addr, reqType, sess.ID, entMode, uint16(maxDownWire), reqBody)
		if errors.Is(reqErr, ErrSessionExpired) {
			if m.OnSessionExpired != nil {
				go m.OnSessionExpired(sess)
			}
			return
		}
		if reqErr != nil {
			ep.markFailure(time.Now())
			moreHint = false
			continue
		}

		ep.markSuccess()
		ep.usedCount.Add(1)
		moreHint = hasMore

		if len(respBody) > 0 && !bytes.HasPrefix(respBody, []byte(`{"status":`)) {
			packed, decErr := sess.Codec().Decode(entMode, respBody)
			if decErr == nil {
				pkts, uErr := UnpackBatch(packed)
				if uErr == nil {
					for _, pkt := range pkts {
						_ = sess.IngestWirePacket(pkt)
					}
				}
			}
		}
	}
}
