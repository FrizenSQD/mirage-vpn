package crypto

import (
	"testing"
	"time"
)

func nonceN(i int) (n [stealthNonceSize]byte) {
	n[0], n[1], n[2], n[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
	n[15] = 0xA5
	return n
}

func TestReplayCacheNeverWipesEverythingUnderLoad(t *testing.T) {
	rc := newReplayCacheWithLimit(100)
	now := time.Unix(1790000000, 0)

	for i := 0; i < 100; i++ {
		if !rc.CheckAndAdd(nonceN(i), now) {
			t.Fatalf("fresh nonce %d rejected", i)
		}
	}
	// Generation is full: the next nonce triggers an early rotation, but the
	// previous generation (all 100 nonces) must still be remembered.
	if !rc.CheckAndAdd(nonceN(1000), now) {
		t.Fatal("fresh nonce rejected after early rotation")
	}
	if rc.EarlyRotations != 1 {
		t.Fatalf("EarlyRotations=%d", rc.EarlyRotations)
	}
	for i := 0; i < 100; i++ {
		if rc.CheckAndAdd(nonceN(i), now.Add(time.Second)) {
			t.Fatalf("replay of nonce %d accepted after early rotation (v4.0 full-wipe bug)", i)
		}
	}
}

func TestReplayCacheRemembersForFullTTLAcrossRotation(t *testing.T) {
	rc := NewReplayCache()
	t0 := time.Unix(1790000000, 0)
	if !rc.CheckAndAdd(nonceN(7), t0) {
		t.Fatal("fresh nonce rejected")
	}
	// Just before and just after a normal rotation the nonce must still be known.
	if rc.CheckAndAdd(nonceN(7), t0.Add(replayCacheTTL-time.Second)) {
		t.Fatal("replay accepted before rotation")
	}
	if rc.CheckAndAdd(nonceN(7), t0.Add(replayCacheTTL+time.Second)) {
		t.Fatal("replay accepted right after rotation (must survive in previous generation)")
	}
	// Long after both generations expired, memory is released.
	if !rc.CheckAndAdd(nonceN(8), t0.Add(5*replayCacheTTL)) {
		t.Fatal("fresh nonce rejected after long idle")
	}
	if len(rc.prev) != 0 || len(rc.cur) != 1 {
		t.Fatalf("stale generations not released: cur=%d prev=%d", len(rc.cur), len(rc.prev))
	}
}
