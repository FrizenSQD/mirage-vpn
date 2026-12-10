package carrier

import (
	"bytes"
	"testing"
	"time"
)

// FuzzUnwrapUDPPacket: the UDP listener is reachable by anyone on the internet, so the outer
// unwrapping must never panic or read out of bounds, and must round-trip its own packets.
func FuzzUnwrapUDPPacket(f *testing.F) {
	key := udpOuterKey([]byte("fuzz-public-key-0123456789abcdef"))
	f.Add(wrapUDPPacket(key, udpTypeData, []byte("payload")))
	f.Add(wrapUDPPacket(key, udpTypeHandshake, nil))
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6})
	f.Add(buildQUICInitialDecoy())
	f.Fuzz(func(t *testing.T, data []byte) {
		now := time.Now()
		_, payload, ok := unwrapUDPPacket(key, data, now)
		if ok && len(payload) > len(data) {
			t.Fatalf("payload longer than packet")
		}
		// Round-trip: anything we wrap must unwrap to the same payload.
		w := wrapUDPPacket(key, udpTypeData, data)
		pt, p2, ok2 := unwrapUDPPacket(key, w, now)
		if !ok2 || pt != udpTypeData || !bytes.Equal(p2, data) {
			t.Fatalf("wrap/unwrap round-trip failed (ok=%v type=%#x)", ok2, pt)
		}
	})
}
