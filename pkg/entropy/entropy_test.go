package entropy

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestRandomizedKeyedEntropyCodecUnlinkabilityAndFullStreamStats(t *testing.T) {
	key1 := []byte("0123456789abcdef0123456789abcdef")
	key2 := []byte("fedcba9876543210fedcba9876543210")
	c1 := NewCodec(key1)
	c2 := NewCodec(key2)

	// Identical input with repeated prefix (worst case for deterministic codecs like v1!).
	raw := make([]byte, 2048)
	_, _ = rand.Read(raw)
	copy(raw[:32], bytes.Repeat([]byte{0xAA}, 32))

	rawStats := Analyze(raw)
	if !rawStats.TriggersEntropyDPI {
		t.Fatalf("expected raw ciphertext to trigger high-entropy DPI (H=%.2f)", rawStats.ShannonBits)
	}

	modes := []Mode{ModeASCIIPrintable, ModeJSONMimic, ModeBalanced}
	for _, m := range modes {
		encA := c1.Encode(m, raw)
		encB := c1.Encode(m, raw) // EXACT SAME key & EXACT SAME input!

		// IND-CPA check: encoding the exact same plaintext twice MUST produce completely different wire output!
		if bytes.Equal(encA, encB) {
			t.Fatalf("mode %s is deterministic! Repeated plaintext produced identical wire bytes", m)
		}
		if m != ModeJSONMimic && bytes.Equal(encA[:6], encB[:6]) {
			t.Fatalf("mode %s leaked identical prefix on identical input: %q vs %q", m, encA[:6], encB[:6])
		}

		decA, err := c1.Decode(m, encA)
		if err != nil || !bytes.Equal(decA, raw) {
			t.Fatalf("mode %s decode A failed: %v", m, err)
		}
		decB, err := c1.Decode(m, encB)
		if err != nil || !bytes.Equal(decB, raw) {
			t.Fatalf("mode %s decode B failed: %v", m, err)
		}

		// Wrong key MUST fail or produce garbage (never equal to raw).
		if decWrong, err := c2.Decode(m, encA); err == nil && bytes.Equal(decWrong, raw) {
			t.Fatalf("mode %s decoded identically with wrong key!", m)
		}

		st := Analyze(encA)
		if st.TriggersEntropyDPI {
			t.Fatalf("mode %s triggered full-stream entropy DPI: H=%.2f maxWin=%.2f printable=%.2f",
				m, st.ShannonBits, st.MaxWindowShannon, st.PrintableRatio)
		}
		if st.PrintableRatio < 0.99 {
			t.Fatalf("mode %s expected printable ASCII, got %.2f", m, st.PrintableRatio)
		}
		t.Logf("mode=%-16s len=%4d overhead=%.2fx H=%.2f maxWin256=%.2f printable=%.1f%%",
			m, len(encA), float64(len(encA))/float64(len(raw)), st.ShannonBits, st.MaxWindowShannon, st.PrintableRatio*100)
	}
}
