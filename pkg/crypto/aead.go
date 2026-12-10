package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"sync"
)

const (
	headerSaltSize  = 12
	plainHeaderSize = 2 + 8 + 1 // Epoch(2) + Seq(8) + Flags(1) = 11B (SessionID is IMPLICIT in AAD, NEVER on wire!)
	// WireHeaderSize = HeaderSalt(12) + MaskedHeader(11) = 23B; completely random-looking per packet!
	WireHeaderSize = headerSaltSize + plainHeaderSize
	// WireOverhead = WireHeaderSize + AES-GCM tag(16).
	WireOverhead = WireHeaderSize + 16
)

var (
	ErrReplayDetected = errors.New("mirage/crypto: replay packet detected")
	ErrUnknownEpoch   = errors.New("mirage/crypto: unknown key epoch or auth failed")
	ErrShortPacket    = errors.New("mirage/crypto: packet shorter than wire overhead")
)

// SlidingWindow implements a 512-bit anti-replay bitmap tolerating heavy out-of-order multi-carrier delivery.
type SlidingWindow struct {
	initialized bool
	maxSeq      uint64
	bits        [8]uint64 // 512 bits covering [maxSeq-511 .. maxSeq]
}

const replayWindowSize = 512

func (w *SlidingWindow) CheckAndMark(seq uint64) bool {
	if !w.initialized {
		w.initialized = true
		w.maxSeq = seq
		w.bits = [8]uint64{}
		w.bits[0] = 1
		return true
	}
	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= replayWindowSize {
			w.bits = [8]uint64{}
		} else {
			wordShift := shift / 64
			bitShift := shift % 64
			var next [8]uint64
			for i := 0; i < 8; i++ {
				if uint64(i) < wordShift {
					continue
				}
				src := i - int(wordShift)
				v := w.bits[src] << bitShift
				if bitShift > 0 && src > 0 {
					v |= w.bits[src-1] >> (64 - bitShift)
				}
				next[i] = v
			}
			w.bits = next
		}
		w.bits[0] |= 1
		w.maxSeq = seq
		return true
	}
	diff := w.maxSeq - seq
	if diff >= replayWindowSize {
		return false
	}
	word := diff / 64
	bit := diff % 64
	mask := uint64(1) << bit
	if w.bits[word]&mask != 0 {
		return false
	}
	w.bits[word] |= mask
	return true
}

type epochCipher struct {
	epoch     uint16
	sendGCM   cipher.AEAD
	recvGCM   cipher.AEAD
	sendIV    [ivBaseSize]byte
	recvIV    [ivBaseSize]byte
	headerKey []byte
	recvWin   SlidingWindow
	keys      *SessionKeys
}

// CipherState manages AEAD sealing/opening, QUIC-style Header Protection, epoch ratcheting, and anti-replay.
// Critically: SessionID is NEVER placed in cleartext in the wire packet (only bound into AEAD AAD),
// and Epoch/Seq/Flags are XOR-masked with a fresh 12B per-packet CSPRNG salt + HeaderKey.
type CipherState struct {
	mu        sync.Mutex
	sessionID [SessionIDSize]byte
	isClient  bool
	current   *epochCipher
	previous  *epochCipher
	sendSeq   uint64 // ACKs identify sequences across epochs; never reuse an ACK ID.
}

func newEpochCipher(keys *SessionKeys, isClient bool) (*epochCipher, error) {
	c2sGCM, err := newGCM(keys.C2SKey)
	if err != nil {
		return nil, err
	}
	s2cGCM, err := newGCM(keys.S2CKey)
	if err != nil {
		return nil, err
	}
	ec := &epochCipher{
		epoch:     keys.Epoch,
		headerKey: append([]byte(nil), keys.HeaderKey...),
		keys:      keys,
	}
	if isClient {
		ec.sendGCM = c2sGCM
		ec.recvGCM = s2cGCM
		ec.sendIV = keys.C2SIVBase
		ec.recvIV = keys.S2CIVBase
	} else {
		ec.sendGCM = s2cGCM
		ec.recvGCM = c2sGCM
		ec.sendIV = keys.S2CIVBase
		ec.recvIV = keys.C2SIVBase
	}
	return ec, nil
}

func NewCipherState(sessionID [SessionIDSize]byte, keys *SessionKeys, isClient bool) (*CipherState, error) {
	ec, err := newEpochCipher(keys, isClient)
	if err != nil {
		return nil, err
	}
	return &CipherState{
		sessionID: sessionID,
		isClient:  isClient,
		current:   ec,
	}, nil
}

func buildNonce(ivBase [ivBaseSize]byte, epoch uint16, seq uint64) [aeadNonceSize]byte {
	var nonce [aeadNonceSize]byte
	copy(nonce[0:4], ivBase[:])
	nonce[2] ^= byte(epoch >> 8)
	nonce[3] ^= byte(epoch)
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	return nonce
}

func headerProtectionMask(headerKey []byte, salt []byte) [plainHeaderSize]byte {
	shake := sha3.NewSHAKE256()
	shake.Write([]byte("mirage-v2-hp|"))
	shake.Write(headerKey)
	shake.Write(salt)
	var mask [plainHeaderSize]byte
	_, _ = shake.Read(mask[:])
	return mask
}

func buildAAD(sid [SessionIDSize]byte, salt []byte, plainHdr []byte) [SessionIDSize + headerSaltSize + plainHeaderSize]byte {
	var aad [SessionIDSize + headerSaltSize + plainHeaderSize]byte
	copy(aad[0:SessionIDSize], sid[:])
	copy(aad[SessionIDSize:SessionIDSize+headerSaltSize], salt)
	copy(aad[SessionIDSize+headerSaltSize:], plainHdr)
	return aad
}

// EntropyKey returns the current epoch key used by the controlled-entropy codec.
func (cs *CipherState) EntropyKey() []byte {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return append([]byte(nil), cs.current.keys.EntropyKey...)
}

// CurrentEpoch returns the active cryptographic epoch.
func (cs *CipherState) CurrentEpoch() uint16 {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.current.epoch
}

// Ratchet advances the session to Epoch+1 while retaining the previous epoch for in-flight packets.
func (cs *CipherState) Ratchet() (uint16, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	nextKeys, err := cs.current.keys.NextEpoch()
	if err != nil {
		return 0, err
	}
	nextEC, err := newEpochCipher(nextKeys, cs.isClient)
	if err != nil {
		return 0, err
	}
	cs.previous = cs.current
	cs.current = nextEC
	return nextEC.epoch, nil
}

// SealPacket encrypts an SCL payload with AES-256-GCM and applies per-packet Header Protection.
// Output bytes have zero static/correlatable prefix (SessionID is bound implicitly in AAD, never written to wire).
func (cs *CipherState) SealPacket(flags byte, plaintext []byte) ([]byte, uint64, error) {
	cs.mu.Lock()
	ec := cs.current
	seq := cs.sendSeq
	cs.sendSeq++
	epoch := ec.epoch
	gcm := ec.sendGCM
	ivBase := ec.sendIV
	hpKey := ec.headerKey
	sid := cs.sessionID
	cs.mu.Unlock()

	var salt [headerSaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, 0, err
	}

	var plainHdr [plainHeaderSize]byte
	binary.BigEndian.PutUint16(plainHdr[0:2], epoch)
	binary.BigEndian.PutUint64(plainHdr[2:10], seq)
	plainHdr[10] = flags

	mask := headerProtectionMask(hpKey, salt[:])
	out := make([]byte, WireHeaderSize, WireHeaderSize+len(plaintext)+16)
	copy(out[0:headerSaltSize], salt[:])
	for i := 0; i < plainHeaderSize; i++ {
		out[headerSaltSize+i] = plainHdr[i] ^ mask[i]
	}

	aad := buildAAD(sid, salt[:], plainHdr[:])
	nonce := buildNonce(ivBase, epoch, seq)
	out = gcm.Seal(out, nonce[:], plaintext, aad[:])
	return out, seq, nil
}

func (cs *CipherState) tryOpenWithEpoch(ec *epochCipher, salt, maskedHdr, ct []byte) (plain []byte, seq uint64, epoch uint16, flags byte, err error) {
	mask := headerProtectionMask(ec.headerKey, salt)
	var plainHdr [plainHeaderSize]byte
	for i := 0; i < plainHeaderSize; i++ {
		plainHdr[i] = maskedHdr[i] ^ mask[i]
	}
	epoch = binary.BigEndian.Uint16(plainHdr[0:2])
	if epoch != ec.epoch {
		return nil, 0, 0, 0, ErrUnknownEpoch
	}
	seq = binary.BigEndian.Uint64(plainHdr[2:10])
	flags = plainHdr[10]
	aad := buildAAD(cs.sessionID, salt, plainHdr[:])
	nonce := buildNonce(ec.recvIV, epoch, seq)
	plain, err = ec.recvGCM.Open(nil, nonce[:], ct, aad[:])
	if err != nil {
		return nil, 0, 0, 0, err
	}
	return plain, seq, epoch, flags, nil
}

// OpenPacket removes Header Protection, verifies AES-256-GCM (with implicit SessionID AAD), and checks anti-replay.
func (cs *CipherState) OpenPacket(packet []byte) (plaintext []byte, seq uint64, epoch uint16, flags byte, err error) {
	if len(packet) < WireOverhead {
		return nil, 0, 0, 0, ErrShortPacket
	}
	salt := packet[0:headerSaltSize]
	maskedHdr := packet[headerSaltSize:WireHeaderSize]
	ct := packet[WireHeaderSize:]

	cs.mu.Lock()
	defer cs.mu.Unlock()

	// 1. Try current epoch (fast path, 99.99% of packets).
	if cs.current != nil {
		if plain, s, ep, fl, oErr := cs.tryOpenWithEpoch(cs.current, salt, maskedHdr, ct); oErr == nil {
			if !cs.current.recvWin.CheckAndMark(s) {
				return nil, s, ep, fl, ErrReplayDetected
			}
			return plain, s, ep, fl, nil
		}
	}

	// 2. Try previous epoch (in-flight packets during rekey grace window).
	if cs.previous != nil {
		if plain, s, ep, fl, oErr := cs.tryOpenWithEpoch(cs.previous, salt, maskedHdr, ct); oErr == nil {
			if !cs.previous.recvWin.CheckAndMark(s) {
				return nil, s, ep, fl, ErrReplayDetected
			}
			return plain, s, ep, fl, nil
		}
	}

	// 3. Try next epoch (peer ratcheted first; advance seamlessly only upon valid GCM verification).
	if cs.current != nil {
		nextKeys, rErr := cs.current.keys.NextEpoch()
		if rErr == nil {
			nextEC, nErr := newEpochCipher(nextKeys, cs.isClient)
			if nErr == nil {
				if plain, s, ep, fl, oErr := cs.tryOpenWithEpoch(nextEC, salt, maskedHdr, ct); oErr == nil {
					if !nextEC.recvWin.CheckAndMark(s) {
						return nil, s, ep, fl, ErrReplayDetected
					}
					cs.previous = cs.current
					cs.current = nextEC
					return plain, s, ep, fl, nil
				}
			}
		}
	}

	return nil, 0, 0, 0, ErrUnknownEpoch
}
