package entropy

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestKeyedEntropyCodecRoundTripAndStats(t *testing.T) {
	key1 := []byte("0123456789abcdef0123456789abcdef")
	key2 := []byte("fedcba9876543210fedcba9876543210")
	c1 := NewCodec(key1)
	c2 := NewCodec(key2)

	raw := make([]byte, 2048)
	_, _ = rand.Read(raw)

	rawStats := Analyze(raw)
	if !rawStats.TriggersEntropyDPI {
		t.Fatalf("expected raw ciphertext to trigger high-entropy DPI (H=%.2f)", rawStats.ShannonBits)
	}

	modes := []Mode{ModeASCIIPrintable, ModeJSONMimic, ModeBalanced}
	for _, m := range modes {
		encoded := c1.Encode(m, raw)
		decoded, err := c1.Decode(m, encoded)
		if err != nil {
			t.Fatalf("mode %s decode failed: %v", m, err)
		}
		if !bytes.Equal(decoded, raw) {
			t.Fatalf("mode %s roundtrip mismatch", m)
		}

		// Different session key must produce completely different wire representation.
		encoded2 := c2.Encode(m, raw)
		if bytes.Equal(encoded, encoded2) {
			t.Fatalf("mode %s encoding is not key-dependent", m)
		}

		st := Analyze(encoded)
		if st.TriggersEntropyDPI {
			t.Fatalf("mode %s unexpectedly triggered entropy DPI: H=%.2f printable=%.2f", m, st.ShannonBits, st.PrintableRatio)
		}
		if st.PrintableRatio < 0.99 {
			t.Fatalf("mode %s expected printable ASCII, got %.2f", m, st.PrintableRatio)
		}
		t.Logf("mode=%-16s len=%4d overhead=%.2fx shannon=%.2f bits/B printable=%.1f%% dpi_block=%v",
			m, len(encoded), float64(len(encoded))/float64(len(raw)), st.ShannonBits, st.PrintableRatio*100, st.TriggersEntropyDPI)
	}
}
