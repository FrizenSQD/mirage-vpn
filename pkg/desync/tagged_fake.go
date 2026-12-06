package desync

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"time"
)

const TaggedFakeBucketSec = 60

func rotl32(v uint32, n uint) uint32 {
	return (v << n) | (v >> (32 - n))
}

func quarterRound(a, b, c, d *uint32) {
	*a += *b
	*d = rotl32(*d^*a, 16)
	*c += *d
	*b = rotl32(*b^*c, 12)
	*a += *b
	*d = rotl32(*d^*a, 8)
	*c += *d
	*b = rotl32(*b^*c, 7)
}

// DeriveDesyncKey derives four 32-bit ARX subkeys from the MIRAGE PSK.
// The hex representation (32 hex chars = 16 bytes) is passed as `key=<hex>` to zapret2's mirage-tagged-desync.lua.
func DeriveDesyncKey(psk []byte) [4]uint32 {
	h := sha3.Sum256(append([]byte("mirage-v3-tagged-desync|"), psk...))
	return [4]uint32{
		binary.BigEndian.Uint32(h[0:4]),
		binary.BigEndian.Uint32(h[4:8]),
		binary.BigEndian.Uint32(h[8:12]),
		binary.BigEndian.Uint32(h[12:16]),
	}
}

func FormatDesyncKeyHex(k [4]uint32) string {
	var b [16]byte
	binary.BigEndian.PutUint32(b[0:4], k[0])
	binary.BigEndian.PutUint32(b[4:8], k[1])
	binary.BigEndian.PutUint32(b[8:12], k[2])
	binary.BigEndian.PutUint32(b[12:16], k[3])
	return hex.EncodeToString(b[:])
}

// ComputeTaggedFakeMarks computes NAT/CGNAT-invariant cryptographic tags for bidirectional Zapret 2.0 desync:
//   - Only fields preserved across NAT/CGNAT are hashed: (dstPort, tcpSeq, tcpAck, 60s time bucket).
//   - Produces a 16-bit IPv4 Identification mark (ipID) and a 32-bit TCP Timestamp mark (tsVal).
//   - Exact bit-for-bit match with Lua implementation in zapret2/mirage-tagged-desync.lua!
//
// Because the VPS runs `nfqws2 --server` and silently drops matching packets (VERDICT_DROP),
// the client can send fake packets with NORMAL TTL and VALID checksums — indistinguishable from real packets to DPI,
// completely eliminating fragile `autottl` / `badsum` / `md5sig` heuristics!
func ComputeTaggedFakeMarks(key [4]uint32, dstPort uint16, tcpSeq, tcpAck uint32, timeBucket uint32) (ipID uint16, tsVal uint32) {
	s0 := key[0] ^ (uint32(dstPort) * 0x9e3779b1)
	s1 := key[1] ^ tcpSeq
	s2 := key[2] ^ tcpAck
	s3 := key[3] ^ timeBucket

	// 8 ARX quarter-rounds (ChaCha-derived 32-bit mixing, identical across Go uint32, Lua 5.3+, and LuaJIT bit).
	for i := 0; i < 8; i++ {
		quarterRound(&s0, &s1, &s2, &s3)
		s0 ^= key[i&3]
		s2 += 0x7f4a7c15
	}
	ipID = uint16((s0 ^ s1) & 0xFFFF)
	tsVal = s2 ^ s3
	return ipID, tsVal
}

// VerifyTaggedFake checks whether an incoming packet carries a valid secret mark within ±1 time bucket (±60s).
// If hasTS is true, both ipID (16-bit) AND tsVal (32-bit) must match (false positive rate: 1 / 2^48!).
// If hasTS is false (no TCP Timestamp option), ipID (16-bit) is checked (only on first 2 data packets via --in-range=-d2).
func VerifyTaggedFake(key [4]uint32, dstPort uint16, tcpSeq, tcpAck uint32, now time.Time, ipID uint16, hasTS bool, tsVal uint32) bool {
	base := uint32(now.Unix() / TaggedFakeBucketSec)
	for delta := int64(-1); delta <= 1; delta++ {
		b := uint32(int64(base) + delta)
		expID, expTS := ComputeTaggedFakeMarks(key, dstPort, tcpSeq, tcpAck, b)
		if ipID == expID && (!hasTS || tsVal == expTS) {
			return true
		}
	}
	return false
}
