package shaper

import (
	"sync"
	"time"
)

// ShapedChunk is a single post-shaping output unit ready for AEAD sealing.
type ShapedChunk struct {
	Payload  []byte
	ChaffLen int
	Delay    time.Duration
}

// Shaper transforms outgoing stream chunks to erase TLS-in-TLS length and timing signatures.
type Shaper struct {
	mu     sync.RWMutex
	policy MorphPolicy
}

func New(policy MorphPolicy) *Shaper {
	return &Shaper{policy: policy}
}

func (s *Shaper) Policy() MorphPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy
}

// UpdatePolicy hot-swaps the active MorphPolicy (e.g., on server FrameMorphUpdate or AutoCircular switch).
func (s *Shaper) UpdatePolicy(p MorphPolicy) {
	s.mu.Lock()
	s.policy = p
	s.mu.Unlock()
}

// Shape slices and pads an outgoing payload depending on the carrier packet index (0-based).
// For early packets (packetIdx < EarlyPacketCount), large inner handshakes (e.g. 517B TLS ClientHello)
// are split stochastically and padded with FrameChaff to defeat TLS-in-TLS classifiers.
func (s *Shaper) Shape(packetIdx int, payload []byte) []ShapedChunk {
	p := s.Policy()
	if len(payload) == 0 {
		return nil
	}

	// Past the early phase: pass through with occasional lightweight chaff.
	if packetIdx >= p.EarlyPacketCount {
		chaff := 0
		if randFloat01() < p.ChaffProbability*0.35 && p.ChaffMaxBytes > 0 {
			chaff = randIntRange(p.ChaffMinBytes, p.ChaffMaxBytes/2+p.ChaffMinBytes)
		}
		return []ShapedChunk{{
			Payload:  payload,
			ChaffLen: chaff,
			Delay:    0,
		}}
	}

	// Early phase: stochastically split payloads exceeding EarlySplitMax to flatten TLS-in-TLS steps.
	var chunks []ShapedChunk
	rem := payload
	for len(rem) > 0 {
		cut := len(rem)
		if p.EarlySplitMax > 0 && cut > p.EarlySplitMax {
			cut = randIntRange(p.EarlySplitMin, p.EarlySplitMax)
			if cut <= 0 || cut > len(rem) {
				cut = len(rem)
			}
		}
		chaff := 0
		if randFloat01() < p.ChaffProbability || cut < p.EarlySplitMin {
			chaff = randIntRange(p.ChaffMinBytes, p.ChaffMaxBytes)
		}
		delay := time.Duration(0)
		if p.JitterMaxMs > 0 {
			delay = time.Duration(randIntRange(p.JitterMinMs, p.JitterMaxMs)) * time.Millisecond
		}
		chunks = append(chunks, ShapedChunk{
			Payload:  rem[:cut],
			ChaffLen: chaff,
			Delay:    delay,
		})
		rem = rem[cut:]
	}
	return chunks
}
