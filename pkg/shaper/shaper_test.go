package shaper

import (
	"bytes"
	"testing"
)

func TestShaperSplitsInnerTLSHandshakeAndReassembles(t *testing.T) {
	sh := New(DefaultAntiTSPU())
	// Simulated 517-byte inner TLS 1.3 ClientHello inside tunnel.
	innerCH := bytes.Repeat([]byte{0x16, 0x03, 0x01, 0x02}, 130)

	chunks := sh.Shape(0, innerCH)
	if len(chunks) < 2 {
		t.Fatalf("expected early inner TLS handshake (%dB) to be split into >=2 chunks, got %d", len(innerCH), len(chunks))
	}

	var reassembled []byte
	totalChaff := 0
	for _, ch := range chunks {
		reassembled = append(reassembled, ch.Payload...)
		totalChaff += ch.ChaffLen
	}
	if !bytes.Equal(reassembled, innerCH) {
		t.Fatal("shaped chunks did not reassemble identically to original payload")
	}

	// Verify budget stays strictly below 16,384B saturation point.
	p := sh.Policy()
	for i := 0; i < 100; i++ {
		b := p.NextCarrierBudget()
		if b >= 16384 {
			t.Fatalf("carrier budget %d exceeded 16KB threshold", b)
		}
	}

	// Dynamic server policy update (AnyTLS-style).
	sh.UpdatePolicy(AggressiveSub16KB())
	if sh.Policy().PolicyID != 2 {
		t.Fatal("failed to update policy dynamically")
	}
	t.Logf("split 520B inner handshake into %d chunks (total chaff=%dB)", len(chunks), totalChaff)
}
