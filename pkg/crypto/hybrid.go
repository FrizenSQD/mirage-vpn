package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const (
	SessionIDSize      = 16
	x25519KeySize      = 32
	aeadKeySize        = 32
	aeadNonceSize      = 12
	ivBaseSize         = 4
	handshakeInitMin   = x25519KeySize + mlkem.CiphertextSize768 + aeadNonceSize + 2 + 16
	handshakeAcceptMin = x25519KeySize + aeadNonceSize + 16
)

var (
	ErrMalformedHandshake = errors.New("mirage/crypto: malformed handshake message")
	ErrHandshakeAuth      = errors.New("mirage/crypto: handshake authentication failed")
)

// ServerIdentity holds the long-term hybrid keys of a MIRAGE server.
type ServerIdentity struct {
	PSK        []byte
	X25519Priv *ecdh.PrivateKey
	MLKEMPriv  *mlkem.DecapsulationKey768
}

// PublicBundle contains the server public keys plus optional per-user credentials for multi-user servers.
type PublicBundle struct {
	PSK          []byte           `json:"psk"`
	X25519Pub    []byte           `json:"x25519_pub"`
	MLKEMPub     []byte           `json:"mlkem_pub"`
	UserID       [UserIDSize]byte `json:"-"`
	UserSecret   []byte           `json:"-"`
	HasUserCreds bool             `json:"-"`
}

// AuthKey returns the per-user personal secret in multi-user mode (Zero-Shared-PSK!),
// or falls back to the group PSK in single-user mode.
func (p *PublicBundle) AuthKey() []byte {
	if p.HasUserCreds && len(p.UserSecret) >= 16 {
		return p.UserSecret
	}
	return p.PSK
}

// GenerateKnockToken automatically produces a 56-byte Zero-Shared-PSK sealed token when UserID/UserSecret are configured
// (requiring NO group PSK!), or a 32-byte group PSK token in single-user deployments.
func (p *PublicBundle) GenerateKnockToken(carrierTag string, now time.Time) ([]byte, error) {
	if p.HasUserCreds {
		tok, err := GenerateSealedUserToken(p.X25519Pub, p.UserID, p.UserSecret, carrierTag, now)
		if err != nil {
			return nil, err
		}
		return tok[:], nil
	}
	tok, err := GenerateStealthToken(p.PSK, carrierTag, now)
	if err != nil {
		return nil, err
	}
	return tok[:], nil
}

// IdentityConfig is a serializable representation of ServerIdentity.
type IdentityConfig struct {
	PSK        string `json:"psk"`
	X25519Priv string `json:"x25519_priv"`
	MLKEMSeed  string `json:"mlkem_seed"`
	X25519Pub  string `json:"x25519_pub"`
	MLKEMPub   string `json:"mlkem_pub"`
}

// GenerateServerIdentity generates a fresh PSK + X25519 + ML-KEM-768 hybrid identity.
func GenerateServerIdentity() (*ServerIdentity, error) {
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		return nil, err
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pqPriv, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &ServerIdentity{
		PSK:        psk,
		X25519Priv: xPriv,
		MLKEMPriv:  pqPriv,
	}, nil
}

func (id *ServerIdentity) PublicBundle() *PublicBundle {
	return &PublicBundle{
		PSK:       append([]byte(nil), id.PSK...),
		X25519Pub: append([]byte(nil), id.X25519Priv.PublicKey().Bytes()...),
		MLKEMPub:  append([]byte(nil), id.MLKEMPriv.EncapsulationKey().Bytes()...),
	}
}

func (id *ServerIdentity) ExportConfig() IdentityConfig {
	return IdentityConfig{
		PSK:        base64.StdEncoding.EncodeToString(id.PSK),
		X25519Priv: base64.StdEncoding.EncodeToString(id.X25519Priv.Bytes()),
		MLKEMSeed:  base64.StdEncoding.EncodeToString(id.MLKEMPriv.Bytes()),
		X25519Pub:  base64.StdEncoding.EncodeToString(id.X25519Priv.PublicKey().Bytes()),
		MLKEMPub:   base64.StdEncoding.EncodeToString(id.MLKEMPriv.EncapsulationKey().Bytes()),
	}
}

func ParseServerIdentity(cfg IdentityConfig) (*ServerIdentity, error) {
	psk, err := base64.StdEncoding.DecodeString(cfg.PSK)
	if err != nil {
		return nil, fmt.Errorf("decode psk: %w", err)
	}
	xRaw, err := base64.StdEncoding.DecodeString(cfg.X25519Priv)
	if err != nil {
		return nil, fmt.Errorf("decode x25519_priv: %w", err)
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(xRaw)
	if err != nil {
		return nil, fmt.Errorf("parse x25519_priv: %w", err)
	}
	pqSeed, err := base64.StdEncoding.DecodeString(cfg.MLKEMSeed)
	if err != nil {
		return nil, fmt.Errorf("decode mlkem_seed: %w", err)
	}
	pqPriv, err := mlkem.NewDecapsulationKey768(pqSeed)
	if err != nil {
		return nil, fmt.Errorf("parse mlkem_seed: %w", err)
	}
	return &ServerIdentity{
		PSK:        psk,
		X25519Priv: xPriv,
		MLKEMPriv:  pqPriv,
	}, nil
}

func ParsePublicBundle(pskB64, xPubB64, pqPubB64 string) (*PublicBundle, error) {
	psk, err := base64.StdEncoding.DecodeString(pskB64)
	if err != nil {
		return nil, fmt.Errorf("decode psk: %w", err)
	}
	xPub, err := base64.StdEncoding.DecodeString(xPubB64)
	if err != nil {
		return nil, fmt.Errorf("decode x25519_pub: %w", err)
	}
	pqPub, err := base64.StdEncoding.DecodeString(pqPubB64)
	if err != nil {
		return nil, fmt.Errorf("decode mlkem_pub: %w", err)
	}
	if _, err := ecdh.X25519().NewPublicKey(xPub); err != nil {
		return nil, fmt.Errorf("invalid x25519_pub: %w", err)
	}
	if _, err := mlkem.NewEncapsulationKey768(pqPub); err != nil {
		return nil, fmt.Errorf("invalid mlkem_pub: %w", err)
	}
	return &PublicBundle{PSK: psk, X25519Pub: xPub, MLKEMPub: pqPub}, nil
}

// ParsePublicBundleWithUser parses server public keys and optional per-user revocation credentials.
// In multi-user mode (user_id_hex + user_secret provided), group PSK is OPTIONAL and may be omitted completely (Zero-Shared-PSK)!
func ParsePublicBundleWithUser(pskB64, xPubB64, pqPubB64, userIDHex, userSecretB64 string) (*PublicBundle, error) {
	hasUser := userIDHex != "" || userSecretB64 != ""
	var psk []byte
	if pskB64 != "" {
		var err error
		psk, err = base64.StdEncoding.DecodeString(pskB64)
		if err != nil {
			return nil, fmt.Errorf("decode psk: %w", err)
		}
	} else if !hasUser {
		return nil, ErrInvalidPSK
	}
	xPub, err := base64.StdEncoding.DecodeString(xPubB64)
	if err != nil {
		return nil, fmt.Errorf("decode x25519_pub: %w", err)
	}
	pqPub, err := base64.StdEncoding.DecodeString(pqPubB64)
	if err != nil {
		return nil, fmt.Errorf("decode mlkem_pub: %w", err)
	}
	if _, err := ecdh.X25519().NewPublicKey(xPub); err != nil {
		return nil, fmt.Errorf("invalid x25519_pub: %w", err)
	}
	if _, err := mlkem.NewEncapsulationKey768(pqPub); err != nil {
		return nil, fmt.Errorf("invalid mlkem_pub: %w", err)
	}
	pub := &PublicBundle{PSK: psk, X25519Pub: xPub, MLKEMPub: pqPub}
	if hasUser {
		uidRaw, err := hex.DecodeString(userIDHex)
		if err != nil || len(uidRaw) != UserIDSize {
			return nil, errors.New("mirage/crypto: invalid user_id_hex (must be 16 hex chars)")
		}
		sec, err := base64.StdEncoding.DecodeString(userSecretB64)
		if err != nil || len(sec) < 16 {
			return nil, errors.New("mirage/crypto: invalid user_secret")
		}
		copy(pub.UserID[:], uidRaw)
		pub.UserSecret = sec
		pub.HasUserCreds = true
	}
	return pub, nil
}

// SessionKeys holds bidirectional AEAD keys, IV bases, QUIC-style Header Protection key,
// randomized entropy codec key, and ratchet secret for a cryptographic epoch.
type SessionKeys struct {
	Epoch      uint16
	C2SKey     []byte // 32B AES-256-GCM
	S2CKey     []byte // 32B AES-256-GCM
	C2SIVBase  [ivBaseSize]byte
	S2CIVBase  [ivBaseSize]byte
	HeaderKey  []byte // 32B key for per-packet Header Protection (eliminates cleartext headers)
	EntropyKey []byte // 32B key for randomized controlled-entropy codec
	RatchetKey []byte // 32B secret for forward-secret rekeying
}

func deriveEpochKeys(epoch uint16, master []byte, salt []byte) (*SessionKeys, error) {
	info := fmt.Sprintf("mirage-v2-epoch-%d", epoch)
	material, err := hkdf.Key(sha3.New256, master, salt, info, 32+32+4+4+32+32+32)
	if err != nil {
		return nil, err
	}
	sk := &SessionKeys{
		Epoch:      epoch,
		C2SKey:     append([]byte(nil), material[0:32]...),
		S2CKey:     append([]byte(nil), material[32:64]...),
		HeaderKey:  append([]byte(nil), material[72:104]...),
		EntropyKey: append([]byte(nil), material[104:136]...),
		RatchetKey: append([]byte(nil), material[136:168]...),
	}
	copy(sk.C2SIVBase[:], material[64:68])
	copy(sk.S2CIVBase[:], material[68:72])
	return sk, nil
}

// NextEpoch performs one-way key ratcheting for Perfect Forward Secrecy.
func (sk *SessionKeys) NextEpoch() (*SessionKeys, error) {
	nextEpoch := sk.Epoch + 1
	salt := sha3.Sum256(append([]byte("mirage-v2-ratchet|"), sk.RatchetKey...))
	return deriveEpochKeys(nextEpoch, sk.RatchetKey, salt[:])
}

// ClientHandshakeState stores ephemeral client handshake values between ClientStart and ClientFinish.
type ClientHandshakeState struct {
	cePriv   *ecdh.PrivateKey
	dh1      []byte
	ssPQ     []byte
	psk      []byte
	initWire []byte
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// ClientStartHandshake builds a 1-RTT PQ-Hybrid (X25519 + ML-KEM-768) ClientInit message.
// Uses per-user UserSecret in multi-user mode (Zero-Shared-PSK) or group PSK in single-user mode.
func ClientStartHandshake(pub *PublicBundle, sessionID [SessionIDSize]byte, clientMeta []byte) ([]byte, *ClientHandshakeState, error) {
	authSecret := pub.AuthKey()
	if len(authSecret) < 16 {
		return nil, nil, ErrInvalidPSK
	}
	cePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	srvXPub, err := ecdh.X25519().NewPublicKey(pub.X25519Pub)
	if err != nil {
		return nil, nil, err
	}
	dh1, err := cePriv.ECDH(srvXPub)
	if err != nil {
		return nil, nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(pub.MLKEMPub)
	if err != nil {
		return nil, nil, err
	}
	ssPQ, ctPQ := ek.Encapsulate()

	cePubBytes := cePriv.PublicKey().Bytes()
	ikm := make([]byte, 0, len(dh1)+len(ssPQ)+len(authSecret))
	ikm = append(ikm, dh1...)
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, authSecret...)

	aad := make([]byte, 0, len(cePubBytes)+len(ctPQ))
	aad = append(aad, cePubBytes...)
	aad = append(aad, ctPQ...)

	initKey, err := hkdf.Key(sha3.New256, ikm, []byte("mirage-v2-init"), string(aad), aeadKeySize)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := newGCM(initKey)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, aeadNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}

	plain := make([]byte, SessionIDSize+len(clientMeta))
	copy(plain[:SessionIDSize], sessionID[:])
	copy(plain[SessionIDSize:], clientMeta)
	enc := gcm.Seal(nil, nonce, plain, aad)
	if len(enc) > 65535 {
		return nil, nil, errors.New("mirage/crypto: client metadata too large")
	}

	wire := make([]byte, 0, x25519KeySize+len(ctPQ)+aeadNonceSize+2+len(enc))
	wire = append(wire, cePubBytes...)
	wire = append(wire, ctPQ...)
	wire = append(wire, nonce...)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(enc)))
	wire = append(wire, lenBuf[:]...)
	wire = append(wire, enc...)

	state := &ClientHandshakeState{
		cePriv:   cePriv,
		dh1:      dh1,
		ssPQ:     ssPQ,
		psk:      append([]byte(nil), authSecret...),
		initWire: append([]byte(nil), wire...),
	}
	return wire, state, nil
}

// ServerProcessHandshake processes a single-user (group PSK) handshake.
func ServerProcessHandshake(id *ServerIdentity, initWire []byte, serverMeta []byte) ([]byte, *SessionKeys, [SessionIDSize]byte, []byte, error) {
	return ServerProcessHandshakeWithAuth(id, id.PSK, initWire, serverMeta)
}

// ServerProcessHandshakeWithAuth decapsulates ML-KEM-768, performs X25519 DH1+DH2 (PFS), derives SessionKeys
// bound to authSecret (per-user UserSecret in multi-user mode, or group PSK in single-user mode), and produces ServerAccept.
func ServerProcessHandshakeWithAuth(id *ServerIdentity, authSecret []byte, initWire []byte, serverMeta []byte) ([]byte, *SessionKeys, [SessionIDSize]byte, []byte, error) {
	if len(authSecret) < 16 {
		authSecret = id.PSK
	}
	var sid [SessionIDSize]byte
	if len(initWire) < handshakeInitMin {
		return nil, nil, sid, nil, ErrMalformedHandshake
	}
	off := 0
	cePubBytes := initWire[off : off+x25519KeySize]
	off += x25519KeySize
	ctPQ := initWire[off : off+mlkem.CiphertextSize768]
	off += mlkem.CiphertextSize768
	nonce := initWire[off : off+aeadNonceSize]
	off += aeadNonceSize
	encLen := int(binary.BigEndian.Uint16(initWire[off : off+2]))
	off += 2
	if len(initWire) < off+encLen {
		return nil, nil, sid, nil, ErrMalformedHandshake
	}
	enc := initWire[off : off+encLen]
	exactInit := initWire[:off+encLen]

	cePub, err := ecdh.X25519().NewPublicKey(cePubBytes)
	if err != nil {
		return nil, nil, sid, nil, ErrMalformedHandshake
	}
	dh1, err := id.X25519Priv.ECDH(cePub)
	if err != nil {
		return nil, nil, sid, nil, ErrHandshakeAuth
	}
	ssPQ, err := id.MLKEMPriv.Decapsulate(ctPQ)
	if err != nil {
		return nil, nil, sid, nil, ErrHandshakeAuth
	}

	ikm := make([]byte, 0, len(dh1)+len(ssPQ)+len(authSecret))
	ikm = append(ikm, dh1...)
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, authSecret...)

	aad := make([]byte, 0, len(cePubBytes)+len(ctPQ))
	aad = append(aad, cePubBytes...)
	aad = append(aad, ctPQ...)

	initKey, err := hkdf.Key(sha3.New256, ikm, []byte("mirage-v2-init"), string(aad), aeadKeySize)
	if err != nil {
		return nil, nil, sid, nil, err
	}
	gcm, err := newGCM(initKey)
	if err != nil {
		return nil, nil, sid, nil, err
	}
	plain, err := gcm.Open(nil, nonce, enc, aad)
	if err != nil || len(plain) < SessionIDSize {
		return nil, nil, sid, nil, ErrHandshakeAuth
	}
	copy(sid[:], plain[:SessionIDSize])
	clientMeta := append([]byte(nil), plain[SessionIDSize:]...)

	sePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, sid, nil, err
	}
	dh2, err := sePriv.ECDH(cePub)
	if err != nil {
		return nil, nil, sid, nil, err
	}
	sePubBytes := sePriv.PublicKey().Bytes()

	tHash := sha3.New256()
	tHash.Write(exactInit)
	tHash.Write(sePubBytes)
	transcript := tHash.Sum(nil)

	masterIKM := make([]byte, 0, len(dh1)+len(dh2)+len(ssPQ)+len(authSecret))
	masterIKM = append(masterIKM, dh1...)
	masterIKM = append(masterIKM, dh2...)
	masterIKM = append(masterIKM, ssPQ...)
	masterIKM = append(masterIKM, authSecret...)

	master, err := hkdf.Key(sha3.New256, masterIKM, transcript, "mirage-v2-master", 32)
	if err != nil {
		return nil, nil, sid, nil, err
	}
	keys, err := deriveEpochKeys(0, master, transcript)
	if err != nil {
		return nil, nil, sid, nil, err
	}

	acceptKey, err := hkdf.Key(sha3.New256, master, transcript, "mirage-v2-accept", aeadKeySize)
	if err != nil {
		return nil, nil, sid, nil, err
	}
	acceptGCM, err := newGCM(acceptKey)
	if err != nil {
		return nil, nil, sid, nil, err
	}
	acceptNonce := make([]byte, aeadNonceSize)
	if _, err := rand.Read(acceptNonce); err != nil {
		return nil, nil, sid, nil, err
	}
	encAccept := acceptGCM.Seal(nil, acceptNonce, serverMeta, transcript)

	acceptWire := make([]byte, 0, x25519KeySize+aeadNonceSize+len(encAccept))
	acceptWire = append(acceptWire, sePubBytes...)
	acceptWire = append(acceptWire, acceptNonce...)
	acceptWire = append(acceptWire, encAccept...)

	return acceptWire, keys, sid, clientMeta, nil
}

// ClientFinishHandshake verifies ServerAccept and derives matching SessionKeys.
func ClientFinishHandshake(state *ClientHandshakeState, acceptWire []byte) (*SessionKeys, []byte, error) {
	if len(acceptWire) < handshakeAcceptMin {
		return nil, nil, ErrMalformedHandshake
	}
	sePubBytes := acceptWire[:x25519KeySize]
	acceptNonce := acceptWire[x25519KeySize : x25519KeySize+aeadNonceSize]
	encAccept := acceptWire[x25519KeySize+aeadNonceSize:]

	sePub, err := ecdh.X25519().NewPublicKey(sePubBytes)
	if err != nil {
		return nil, nil, ErrMalformedHandshake
	}
	dh2, err := state.cePriv.ECDH(sePub)
	if err != nil {
		return nil, nil, ErrHandshakeAuth
	}

	tHash := sha3.New256()
	tHash.Write(state.initWire)
	tHash.Write(sePubBytes)
	transcript := tHash.Sum(nil)

	masterIKM := make([]byte, 0, len(state.dh1)+len(dh2)+len(state.ssPQ)+len(state.psk))
	masterIKM = append(masterIKM, state.dh1...)
	masterIKM = append(masterIKM, dh2...)
	masterIKM = append(masterIKM, state.ssPQ...)
	masterIKM = append(masterIKM, state.psk...)

	master, err := hkdf.Key(sha3.New256, masterIKM, transcript, "mirage-v2-master", 32)
	if err != nil {
		return nil, nil, err
	}
	keys, err := deriveEpochKeys(0, master, transcript)
	if err != nil {
		return nil, nil, err
	}

	acceptKey, err := hkdf.Key(sha3.New256, master, transcript, "mirage-v2-accept", aeadKeySize)
	if err != nil {
		return nil, nil, err
	}
	acceptGCM, err := newGCM(acceptKey)
	if err != nil {
		return nil, nil, err
	}
	serverMeta, err := acceptGCM.Open(nil, acceptNonce, encAccept, transcript)
	if err != nil {
		return nil, nil, ErrHandshakeAuth
	}
	return keys, serverMeta, nil
}
