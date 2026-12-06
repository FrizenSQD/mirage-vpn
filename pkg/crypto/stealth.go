package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"sync"
	"time"
)

const (
	// StealthTokenSize is 16 bytes nonce + 16 bytes truncated HMAC-SHA3-256.
	StealthTokenSize     = 32
	stealthNonceSize     = 16
	stealthTagSize       = 16
	stealthBucketSec     = 60
	stealthWindowBuckets = 5 // ±5 minutes clock skew tolerance (±300s)
	replayCacheTTL       = 11 * time.Minute
	replayCacheLimit     = 65536

	// UDPRouteSize = 12B CSPRNG salt + 16B masked SessionID (unlinkable across packets).
	UDPRouteSize = 12 + SessionIDSize
)

var ErrInvalidPSK = errors.New("mirage/crypto: PSK must be at least 16 bytes")

// ReplayCache stores recently seen stealth nonces to defeat active replay probes.
type ReplayCache struct {
	mu      sync.Mutex
	entries map[[stealthNonceSize]byte]time.Time
	lastGC  time.Time
}

func NewReplayCache() *ReplayCache {
	return &ReplayCache{
		entries: make(map[[stealthNonceSize]byte]time.Time, 1024),
		lastGC:  time.Now(),
	}
}

func (rc *ReplayCache) CheckAndAdd(nonce [stealthNonceSize]byte, now time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	if now.Sub(rc.lastGC) > 15*time.Second || len(rc.entries) >= replayCacheLimit {
		cutoff := now.Add(-replayCacheTTL)
		for k, ts := range rc.entries {
			if ts.Before(cutoff) {
				delete(rc.entries, k)
			}
		}
		if len(rc.entries) >= replayCacheLimit {
			rc.entries = make(map[[stealthNonceSize]byte]time.Time, 1024)
		}
		rc.lastGC = now
	}

	if ts, exists := rc.entries[nonce]; exists && now.Sub(ts) < replayCacheTTL {
		return false
	}
	rc.entries[nonce] = now
	return true
}

func computeStealthTag(psk []byte, carrierTag string, bucket uint64, nonce []byte) [stealthTagSize]byte {
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, psk)
	mac.Write([]byte("mirage-v2-knock|"))
	mac.Write([]byte(carrierTag))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], bucket)
	mac.Write(b[:])
	mac.Write(nonce)
	sum := mac.Sum(nil)
	var tag [stealthTagSize]byte
	copy(tag[:], sum[:stealthTagSize])
	return tag
}

// GenerateStealthToken creates a zero-signature cryptographic knock token indistinguishable from random bytes.
func GenerateStealthToken(psk []byte, carrierTag string, now time.Time) ([StealthTokenSize]byte, error) {
	var out [StealthTokenSize]byte
	if len(psk) < 16 {
		return out, ErrInvalidPSK
	}
	if _, err := rand.Read(out[:stealthNonceSize]); err != nil {
		return out, err
	}
	bucket := uint64(now.Unix() / stealthBucketSec)
	tag := computeStealthTag(psk, carrierTag, bucket, out[:stealthNonceSize])
	copy(out[stealthNonceSize:], tag[:])
	return out, nil
}

// VerifyStealthTokenDetailed validates a knock token and explicitly distinguishes an in-path replay attack
// (a valid HMAC tag with a previously seen nonce) from forged/random probes.
func VerifyStealthTokenDetailed(psk []byte, carrierTag string, token []byte, now time.Time, cache *ReplayCache) (ok bool, isReplay bool) {
	if len(psk) < 16 || len(token) != StealthTokenSize {
		return false, false
	}
	nonce := token[:stealthNonceSize]
	gotTag := token[stealthNonceSize:]

	baseBucket := now.Unix() / stealthBucketSec
	matched := 0
	for delta := int64(-stealthWindowBuckets); delta <= stealthWindowBuckets; delta++ {
		b := baseBucket + delta
		if b < 0 {
			continue
		}
		expected := computeStealthTag(psk, carrierTag, uint64(b), nonce)
		matched |= subtle.ConstantTimeCompare(gotTag, expected[:])
	}
	if matched != 1 {
		return false, false
	}
	if cache != nil {
		var key [stealthNonceSize]byte
		copy(key[:], nonce)
		if !cache.CheckAndAdd(key, now) {
			return false, true
		}
	}
	return true, false
}

// VerifyStealthToken validates a knock token within a ±30s skew window and enforces anti-replay protection.
func VerifyStealthToken(psk []byte, carrierTag string, token []byte, now time.Time, cache *ReplayCache) bool {
	ok, _ := VerifyStealthTokenDetailed(psk, carrierTag, token, now, cache)
	return ok
}

// MaskUDPSessionRoute produces a randomized per-packet routing tag (12B salt || masked 16B SessionID)
// so two UDP datagrams belonging to the same session share zero cleartext bytes on the wire.
func MaskUDPSessionRoute(psk []byte, sid [SessionIDSize]byte) ([UDPRouteSize]byte, error) {
	var out [UDPRouteSize]byte
	if _, err := rand.Read(out[:12]); err != nil {
		return out, err
	}
	shake := sha3.NewSHAKE256()
	shake.Write([]byte("mirage-v2-udp-sid|"))
	shake.Write(psk)
	shake.Write(out[:12])
	var mask [SessionIDSize]byte
	_, _ = shake.Read(mask[:])
	for i := 0; i < SessionIDSize; i++ {
		out[12+i] = sid[i] ^ mask[i]
	}
	return out, nil
}

// UnmaskUDPSessionRoute recovers SessionID from a randomized per-packet UDP routing tag.
func UnmaskUDPSessionRoute(psk []byte, route []byte) ([SessionIDSize]byte, error) {
	var sid [SessionIDSize]byte
	if len(route) < UDPRouteSize {
		return sid, ErrShortPacket
	}
	shake := sha3.NewSHAKE256()
	shake.Write([]byte("mirage-v2-udp-sid|"))
	shake.Write(psk)
	shake.Write(route[:12])
	var mask [SessionIDSize]byte
	_, _ = shake.Read(mask[:])
	for i := 0; i < SessionIDSize; i++ {
		sid[i] = route[12+i] ^ mask[i]
	}
	return sid, nil
}
