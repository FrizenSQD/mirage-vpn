package desync

import (
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"
)

func TestTaggedFakeDesyncNATInvariantAndZeroCollision(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	key := DeriveDesyncKey(psk)
	hexKey := FormatDesyncKeyHex(key)
	if len(hexKey) != 32 {
		t.Fatalf("expected 32-char hex desync key, got %d", len(hexKey))
	}

	now := time.Unix(1770000120, 0)
	bucket := uint32(now.Unix() / TaggedFakeBucketSec)
	dstPort := uint16(443)
	seq := uint32(0x12345678)
	ack := uint32(0x9ABCDEF0)

	ipID, tsVal := ComputeTaggedFakeMarks(key, dstPort, seq, ack, bucket)

	// 1. Valid verification at exact time and ±55s skew (independent of client IP/srcPort -> NAT/CGNAT safe!).
	if !VerifyTaggedFake(key, dstPort, seq, ack, now, ipID, true, tsVal) {
		t.Fatal("expected valid tagged fake to verify")
	}
	if !VerifyTaggedFake(key, dstPort, seq, ack, now.Add(55*time.Second), ipID, true, tsVal) {
		t.Fatal("expected valid tagged fake within ±1 bucket skew to verify")
	}

	// 2. Wrong PSK or expired timestamp (>120s) MUST NOT match!
	otherKey := DeriveDesyncKey([]byte("completely-different-secret-key!"))
	if VerifyTaggedFake(otherKey, dstPort, seq, ack, now, ipID, true, tsVal) {
		t.Fatal("wrong key must not verify")
	}
	if VerifyTaggedFake(key, dstPort, seq, ack, now.Add(180*time.Second), ipID, true, tsVal) {
		t.Fatal("expired bucket must not verify")
	}

	// 3. Random legitimate packets (50,000 samples with TCP Timestamp) MUST have 0 false drops!
	var buf [6]byte
	falseDrops := 0
	for i := 0; i < 50000; i++ {
		_, _ = rand.Read(buf[:])
		rID := binary.BigEndian.Uint16(buf[0:2])
		rTS := binary.BigEndian.Uint32(buf[2:6])
		if VerifyTaggedFake(key, dstPort, seq+uint32(i), ack, now, rID, true, rTS) {
			falseDrops++
		}
	}
	if falseDrops != 0 {
		t.Fatalf("expected 0 false drops out of 50,000 real packets with TCP Timestamp, got %d", falseDrops)
	}
	t.Logf("Tagged bidirectional desync verified: key=%s ipID=0x%04x tsVal=0x%08x (0/50000 false drops)", hexKey, ipID, tsVal)
}
