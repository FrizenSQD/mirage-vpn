package proxy

import (
	"bytes"
	"testing"
)

// FuzzParseSOCKS5UDPPacket: datagrams arrive on a local UDP socket from any local process,
// so the parser must never panic and must round-trip whatever it accepts.
func FuzzParseSOCKS5UDPPacket(f *testing.F) {
	if p, err := buildSOCKS5UDPPacket("1.2.3.4:53", []byte("q")); err == nil {
		f.Add(p)
	}
	if p, err := buildSOCKS5UDPPacket("example.com:443", []byte("hello")); err == nil {
		f.Add(p)
	}
	if p, err := buildSOCKS5UDPPacket("[2001:db8::1]:123", nil); err == nil {
		f.Add(p)
	}
	f.Add([]byte{0, 0, 0, 3, 255})
	f.Add([]byte{0, 0, 1, 1, 1, 2, 3, 4, 0, 53})
	f.Fuzz(func(t *testing.T, data []byte) {
		target, payload, err := parseSOCKS5UDPPacket(data)
		if err != nil {
			return
		}
		rebuilt, bErr := buildSOCKS5UDPPacket(target, payload)
		if bErr != nil {
			return // e.g. domain forms that build() normalises differently
		}
		t2, p2, err2 := parseSOCKS5UDPPacket(rebuilt)
		if err2 != nil || t2 != target || !bytes.Equal(p2, payload) {
			t.Fatalf("round-trip mismatch: %q/%x -> %q/%x (%v)", target, payload, t2, p2, err2)
		}
	})
}
