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
	// replayCacheGenLimit caps one generation of the replay cache (two generations are kept).
	replayCacheGenLimit = 262144

	// UDPRouteSize = 12B CSPRNG salt + 16B masked SessionID (unlinkable across packets).
	UDPRouteSize = 12 + SessionIDSize
)

var ErrInvalidPSK = errors.New("mirage/crypto: PSK must be at least 16 bytes")

// ReplayCache stores recently seen stealth nonces to defeat active replay probes.
//
// It uses two generations instead of one big map: every replayCacheTTL the current generation
// becomes the previous one and the oldest is dropped, so a nonce is remembered for at least
// replayCacheTTL (longer than the token validity window). Under extreme load a full generation
// rotates early, dropping only the OLDEST generation - never the whole cache (v4.0 wiped all
// entries at 65536, briefly re-opening the replay window for every captured token).
type ReplayCache struct {
	mu             sync.Mutex
	cur, prev      map[[stealthNonceSize]byte]struct{}
	rotatedAt      time.Time
	genLimit       int
	EarlyRotations uint64
}

func NewReplayCache() *ReplayCache {
	return newReplayCacheWithLimit(replayCacheGenLimit)
}

func newReplayCacheWithLimit(limit int) *ReplayCache {
	return &ReplayCache{
		cur:      make(map[[stealthNonceSize]byte]struct{}, 1024),
		prev:     make(map[[stealthNonceSize]byte]struct{}),
		genLimit: limit,
	}
}

func (rc *ReplayCache) rotateLocked(now time.Time) {
	rc.prev = rc.cur
	rc.cur = make(map[[stealthNonceSize]byte]struct{}, 1024)
	rc.rotatedAt = now
}

func (rc *ReplayCache) CheckAndAdd(nonce [stealthNonceSize]byte, now time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	switch age := now.Sub(rc.rotatedAt); {
	case rc.rotatedAt.IsZero():
		rc.rotatedAt = now
	case age >= 2*replayCacheTTL:
		// Both generations are older than the token validity window.
		rc.rotateLocked(now)
		rc.prev = make(map[[stealthNonceSize]byte]struct{})
	case age >= replayCacheTTL || age < -replayCacheTTL:
		// Normal rotation (or the wall clock jumped backwards by more than one window).
		rc.rotateLocked(now)
	}

	if _, seen := rc.cur[nonce]; seen {
		return false
	}
	if _, seen := rc.prev[nonce]; seen {
		return false
	}
	if len(rc.cur) >= rc.genLimit {
		rc.rotateLocked(now)
		rc.EarlyRotations++
	}
	rc.cur[nonce] = struct{}{}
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
