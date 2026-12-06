package crypto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"sync"
	"time"
)

const (
	UserIDSize = 8
	// UserStealthTokenSize (v3 legacy) = nonce(16B) + maskedUserID(8B) + HMAC-SHA3-256 tag(16B) = 40B.
	UserStealthTokenSize = stealthNonceSize + UserIDSize + stealthTagSize
	// SealedUserTokenSize (v4 Zero-Shared-PSK) = ephemeralX25519Pub(32B) + maskedUserID(8B) + HMAC-SHA3-256(userSecret)(16B) = 56B.
	// Only the server's X25519Priv can unmask UserID; another subscriber with a valid account CANNOT inspect or link other users!
	SealedUserTokenSize = x25519KeySize + UserIDSize + stealthTagSize
)

var (
	ErrUserNotFound = errors.New("mirage/crypto: user not found")
	ErrUserRevoked  = errors.New("mirage/crypto: user access revoked")
)

// UserRecord represents an individual VPN user with independent credentials and instant revocation.
type UserRecord struct {
	ID        [UserIDSize]byte
	Label     string
	Secret    []byte // 32B personal secret
	Revoked   bool
	CreatedAt time.Time
}

// UserConfig is the JSON-serializable format of a UserRecord.
type UserConfig struct {
	IDHex   string `json:"id_hex"`
	Label   string `json:"label"`
	Secret  string `json:"secret"`
	Revoked bool   `json:"revoked"`
}

// UserRegistry manages multi-user authentication with O(1) lookup and instant access revocation.
type UserRegistry struct {
	mu    sync.RWMutex
	users map[[UserIDSize]byte]*UserRecord
}

func NewUserRegistry() *UserRegistry {
	return &UserRegistry{
		users: make(map[[UserIDSize]byte]*UserRecord),
	}
}

// AddUser creates a new user with a fresh random 8-byte ID and 32-byte personal secret.
func (ur *UserRegistry) AddUser(label string) (*UserRecord, error) {
	var id [UserIDSize]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	sec := make([]byte, 32)
	if _, err := rand.Read(sec); err != nil {
		return nil, err
	}
	rec := &UserRecord{
		ID:        id,
		Label:     label,
		Secret:    sec,
		CreatedAt: time.Now(),
	}
	ur.mu.Lock()
	ur.users[id] = rec
	ur.mu.Unlock()
	return rec, nil
}

// LoadUsers imports user records from JSON config entries.
func (ur *UserRegistry) LoadUsers(list []UserConfig) error {
	ur.mu.Lock()
	defer ur.mu.Unlock()
	for _, item := range list {
		idRaw, err := hex.DecodeString(item.IDHex)
		if err != nil || len(idRaw) != UserIDSize {
			return errors.New("mirage/crypto: invalid user id_hex")
		}
		sec, err := base64.StdEncoding.DecodeString(item.Secret)
		if err != nil || len(sec) < 16 {
			return errors.New("mirage/crypto: invalid user secret")
		}
		var id [UserIDSize]byte
		copy(id[:], idRaw)
		ur.users[id] = &UserRecord{
			ID:      id,
			Label:   item.Label,
			Secret:  sec,
			Revoked: item.Revoked,
		}
	}
	return nil
}

// Revoke immediately revokes a user's access (all future packets hit SilentMirror and active sessions can be purged).
func (ur *UserRegistry) Revoke(id [UserIDSize]byte) error {
	ur.mu.Lock()
	defer ur.mu.Unlock()
	rec, ok := ur.users[id]
	if !ok {
		return ErrUserNotFound
	}
	rec.Revoked = true
	return nil
}

func (ur *UserRegistry) Get(id [UserIDSize]byte) (*UserRecord, bool) {
	ur.mu.RLock()
	defer ur.mu.RUnlock()
	rec, ok := ur.users[id]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

func (ur *UserRegistry) Count() int {
	ur.mu.RLock()
	defer ur.mu.RUnlock()
	return len(ur.users)
}

// ExportConfigs returns all users including secrets for atomic disk persistence on the server.
func (ur *UserRegistry) ExportConfigs() []UserConfig {
	ur.mu.RLock()
	defer ur.mu.RUnlock()
	out := make([]UserConfig, 0, len(ur.users))
	for _, rec := range ur.users {
		out = append(out, UserConfig{
			IDHex:   hex.EncodeToString(rec.ID[:]),
			Label:   rec.Label,
			Secret:  base64.StdEncoding.EncodeToString(rec.Secret),
			Revoked: rec.Revoked,
		})
	}
	return out
}

// List returns a safe snapshot of all users (without leaking secrets).
func (ur *UserRegistry) List() []UserRecord {
	ur.mu.RLock()
	defer ur.mu.RUnlock()
	out := make([]UserRecord, 0, len(ur.users))
	for _, rec := range ur.users {
		cp := *rec
		cp.Secret = nil // Never expose raw secrets in list output
		out = append(out, cp)
	}
	return out
}

func maskUserID(groupPSK, nonce []byte, uid [UserIDSize]byte) [UserIDSize]byte {
	h := sha3.New256()
	h.Write([]byte("mirage-v3-uid|"))
	h.Write(groupPSK)
	h.Write(nonce)
	sum := h.Sum(nil)
	var out [UserIDSize]byte
	for i := 0; i < UserIDSize; i++ {
		out[i] = uid[i] ^ sum[i]
	}
	return out
}

func computeUserStealthTag(userSecret []byte, carrierTag string, bucket uint64, nonce []byte, uid [UserIDSize]byte) [stealthTagSize]byte {
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, userSecret)
	mac.Write([]byte("mirage-v3-user-knock|"))
	mac.Write([]byte(carrierTag))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], bucket)
	mac.Write(b[:])
	mac.Write(nonce)
	mac.Write(uid[:])
	sum := mac.Sum(nil)
	var tag [stealthTagSize]byte
	copy(tag[:], sum[:stealthTagSize])
	return tag
}

// GenerateUserStealthToken creates a 40-byte unlinkable per-user knock token:
//   nonce(16B) || maskedUserID(8B) || HMAC-SHA3-256(userSecret, ...)[0:16]
// DPI cannot tell which user (or even whether the same user) sent two requests, while the server resolves the user in O(1)!
func GenerateUserStealthToken(groupPSK []byte, userID [UserIDSize]byte, userSecret []byte, carrierTag string, now time.Time) ([UserStealthTokenSize]byte, error) {
	var out [UserStealthTokenSize]byte
	if len(groupPSK) < 16 || len(userSecret) < 16 {
		return out, ErrInvalidPSK
	}
	if _, err := rand.Read(out[:stealthNonceSize]); err != nil {
		return out, err
	}
	masked := maskUserID(groupPSK, out[:stealthNonceSize], userID)
	copy(out[stealthNonceSize:stealthNonceSize+UserIDSize], masked[:])

	bucket := uint64(now.Unix() / stealthBucketSec)
	tag := computeUserStealthTag(userSecret, carrierTag, bucket, out[:stealthNonceSize], userID)
	copy(out[stealthNonceSize+UserIDSize:], tag[:])
	return out, nil
}

// VerifyUserStealthTokenDetailed validates a 40-byte per-user token in O(1),
// explicitly reporting revocation and in-path replay attacks.
func VerifyUserStealthTokenDetailed(
	groupPSK []byte,
	registry *UserRegistry,
	carrierTag string,
	token []byte,
	now time.Time,
	cache *ReplayCache,
) (uid [UserIDSize]byte, ok bool, isReplay bool, revoked bool) {
	if registry == nil || len(groupPSK) < 16 || len(token) != UserStealthTokenSize {
		return uid, false, false, false
	}
	nonce := token[:stealthNonceSize]
	var masked [UserIDSize]byte
	copy(masked[:], token[stealthNonceSize:stealthNonceSize+UserIDSize])
	gotTag := token[stealthNonceSize+UserIDSize:]

	uid = maskUserID(groupPSK, nonce, masked)
	rec, exists := registry.Get(uid)
	if !exists {
		return uid, false, false, false
	}
	if rec.Revoked {
		return uid, false, false, true
	}

	baseBucket := now.Unix() / stealthBucketSec
	matched := 0
	for delta := int64(-stealthWindowBuckets); delta <= stealthWindowBuckets; delta++ {
		b := baseBucket + delta
		if b < 0 {
			continue
		}
		expected := computeUserStealthTag(rec.Secret, carrierTag, uint64(b), nonce, uid)
		matched |= subtle.ConstantTimeCompare(gotTag, expected[:])
	}
	if matched != 1 {
		return uid, false, false, false
	}
	if cache != nil {
		var key [stealthNonceSize]byte
		copy(key[:], nonce)
		if !cache.CheckAndAdd(key, now) {
			return uid, false, true, false
		}
	}
	return uid, true, false, false
}

// VerifyUserStealthToken verifies a 40-byte per-user token in O(1), enforcing revocation and anti-replay.
func VerifyUserStealthToken(
	groupPSK []byte,
	registry *UserRegistry,
	carrierTag string,
	token []byte,
	now time.Time,
	cache *ReplayCache,
) (uid [UserIDSize]byte, ok bool, revoked bool) {
	u, valid, _, rev := VerifyUserStealthTokenDetailed(groupPSK, registry, carrierTag, token, now, cache)
	return u, valid, rev
}

func sealedUIDMask(shared []byte) [UserIDSize]byte {
	h := sha3.New256()
	h.Write([]byte("mirage-v4-sealed-uid|"))
	h.Write(shared)
	sum := h.Sum(nil)
	var out [UserIDSize]byte
	copy(out[:], sum[:UserIDSize])
	return out
}

func computeSealedUserTag(userSecret []byte, carrierTag string, bucket uint64, ephPub []byte, uid [UserIDSize]byte) [stealthTagSize]byte {
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, userSecret)
	mac.Write([]byte("mirage-v4-sealed-knock|"))
	mac.Write([]byte(carrierTag))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], bucket)
	mac.Write(b[:])
	mac.Write(ephPub)
	mac.Write(uid[:])
	sum := mac.Sum(nil)
	var tag [stealthTagSize]byte
	copy(tag[:], sum[:stealthTagSize])
	return tag
}

// GenerateSealedUserToken creates a v4 56-byte Zero-Shared-PSK knock token:
//
//	ephemeralX25519Pub(32B) || (UserID ^ KDF(ECDH(e_priv, serverX25519Pub))) || HMAC-SHA3-256(userSecret, ...)[0:16]
//
// Even a censor who buys a valid subscription to this server CANNOT unmask other users' IDs or correlate their sessions,
// because no shared group PSK is needed or distributed to clients!
func GenerateSealedUserToken(
	serverX25519Pub []byte,
	userID [UserIDSize]byte,
	userSecret []byte,
	carrierTag string,
	now time.Time,
) ([SealedUserTokenSize]byte, error) {
	var out [SealedUserTokenSize]byte
	if len(userSecret) < 16 {
		return out, ErrInvalidPSK
	}
	srvPub, err := ecdh.X25519().NewPublicKey(serverX25519Pub)
	if err != nil {
		return out, err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return out, err
	}
	shared, err := ephPriv.ECDH(srvPub)
	if err != nil {
		return out, err
	}
	ephPub := ephPriv.PublicKey().Bytes()
	mask := sealedUIDMask(shared)
	var maskedUID [UserIDSize]byte
	for i := 0; i < UserIDSize; i++ {
		maskedUID[i] = userID[i] ^ mask[i]
	}

	bucket := uint64(now.Unix() / stealthBucketSec)
	tag := computeSealedUserTag(userSecret, carrierTag, bucket, ephPub, userID)

	copy(out[0:x25519KeySize], ephPub)
	copy(out[x25519KeySize:x25519KeySize+UserIDSize], maskedUID[:])
	copy(out[x25519KeySize+UserIDSize:], tag[:])
	return out, nil
}

// VerifySealedUserTokenDetailed authenticates a 56-byte Zero-Shared-PSK token in O(1) using server's X25519Priv,
// returning the user's personal Secret so SessionID masking and handshake keys stay completely isolated per user!
func VerifySealedUserTokenDetailed(
	serverX25519Priv *ecdh.PrivateKey,
	registry *UserRegistry,
	carrierTag string,
	token []byte,
	now time.Time,
	cache *ReplayCache,
) (uid [UserIDSize]byte, userSecret []byte, ok bool, isReplay bool, revoked bool) {
	if serverX25519Priv == nil || registry == nil || len(token) != SealedUserTokenSize {
		return uid, nil, false, false, false
	}
	ephPubBytes := token[:x25519KeySize]
	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return uid, nil, false, false, false
	}
	shared, err := serverX25519Priv.ECDH(ephPub)
	if err != nil {
		return uid, nil, false, false, false
	}
	mask := sealedUIDMask(shared)
	for i := 0; i < UserIDSize; i++ {
		uid[i] = token[x25519KeySize+i] ^ mask[i]
	}

	rec, exists := registry.Get(uid)
	if !exists {
		return uid, nil, false, false, false
	}
	if rec.Revoked {
		return uid, nil, false, false, true
	}

	gotTag := token[x25519KeySize+UserIDSize:]
	baseBucket := now.Unix() / stealthBucketSec
	matched := 0
	for delta := int64(-stealthWindowBuckets); delta <= stealthWindowBuckets; delta++ {
		b := baseBucket + delta
		if b < 0 {
			continue
		}
		expected := computeSealedUserTag(rec.Secret, carrierTag, uint64(b), ephPubBytes, uid)
		matched |= subtle.ConstantTimeCompare(gotTag, expected[:])
	}
	if matched != 1 {
		return uid, nil, false, false, false
	}
	if cache != nil {
		sum := sha3.Sum256(ephPubBytes)
		var rKey [stealthNonceSize]byte
		copy(rKey[:], sum[:stealthNonceSize])
		if !cache.CheckAndAdd(rKey, now) {
			return uid, nil, false, true, false
		}
	}
	return uid, append([]byte(nil), rec.Secret...), true, false, false
}
