package desync

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

const taggedFakeSalt = "mirage-v3-tagged-fake"

// DeriveDesyncKey derives a 16-byte raw key from the MIRAGE PSK using standard RFC 5869 HKDF-SHA256.
// The 32-char hex representation is shared between client nfqws2/winws2 and VPS `nfqws2 --server`.
func DeriveDesyncKey(psk []byte) []byte {
	key, err := hkdf.Key(sha256.New, psk, []byte("mirage-v3-desync-kdf"), "tagged-fake-key", 16)
	if err != nil {
		// Fallback impossible for valid sha256 + 16B len.
		h := sha256.Sum256(psk)
		return h[:16]
	}
	return key
}

func FormatDesyncKeyHex(key []byte) string {
	return hex.EncodeToString(key)
}

// ComputeTaggedFakeMarks computes NAT/CGNAT-invariant marks using standard RFC 5869 HKDF-SHA256
// — bit-for-bit identical to zapret2's built-in C-backed `hkdf("sha256", salt, key, info, 6)`!
//
// Design properties (v3.1):
//   - Standard cryptography (HKDF-SHA256 / HMAC-SHA256), zero custom hash primitives.
//   - NO time bucket: (tcpSeq, tcpAck) are already unique 64-bit random values per TCP connection,
//     so client/server clock skew can NEVER break verification or leak a fake into the server TCP stack.
//   - Known operational limits (explicitly documented):
//       * IPv4 only (IPv6 has no IP ID field).
//       * On Windows, TCP Timestamps are disabled by default (16-bit IP ID only -> ~1/65536 false-drop rate
//         on first packet; enable via `netsh int tcp set global timestamps=enabled` for full 48-bit protection).
//       * Random IP ID / TSval jumps deviate from sequential OS counters (trade-off vs fragile autottl).
//       * Fails if a NAT/middlebox rewrites IP ID or TCP seq.
func ComputeTaggedFakeMarks(key []byte, dstPort uint16, tcpSeq, tcpAck uint32) (ipID uint16, tsVal uint32) {
	var info [10]byte
	binary.BigEndian.PutUint16(info[0:2], dstPort)
	binary.BigEndian.PutUint32(info[2:6], tcpSeq)
	binary.BigEndian.PutUint32(info[6:10], tcpAck)

	okm, err := hkdf.Key(sha256.New, key, []byte(taggedFakeSalt), string(info[:]), 6)
	if err != nil || len(okm) < 6 {
		return 0, 0
	}
	ipID = binary.BigEndian.Uint16(okm[0:2])
	tsVal = binary.BigEndian.Uint32(okm[2:6])
	return ipID, tsVal
}

// VerifyTaggedFake checks whether an incoming packet matches the HKDF-SHA256 secret mark.
// No clock synchronization required!
func VerifyTaggedFake(key []byte, dstPort uint16, tcpSeq, tcpAck uint32, ipID uint16, hasTS bool, tsVal uint32) bool {
	expID, expTS := ComputeTaggedFakeMarks(key, dstPort, tcpSeq, tcpAck)
	return ipID == expID && (!hasTS || tsVal == expTS)
}
