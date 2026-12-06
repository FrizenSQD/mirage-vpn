package crypto

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"sync"
)

const (
	// WireHeaderSize = SessionID(16) + Epoch(2) + Seq(8) + Flags(1).
	WireHeaderSize = SessionIDSize + 2 + 8 + 1
	// WireOverhead = WireHeaderSize + AES-GCM tag(16).
	WireOverhead = WireHeaderSize + 16
)

var (
	ErrReplayDetected = errors.New("mirage/crypto: replay packet detected")
	ErrUnknownEpoch   = errors.New("mirage/crypto: unknown key epoch")
	ErrShortPacket    = errors.New("mirage/crypto: packet shorter than wire overhead")
	ErrSessionMismatch = errors.New("mirage/crypto: session ID mismatch")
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
	sendSeq   uint64
	recvWin   SlidingWindow
	keys      *SessionKeys
}

// CipherState manages AEAD sealing/opening, epoch ratcheting and anti-replay for one logical session.
type CipherState struct {
	mu        sync.Mutex
	sessionID [SessionIDSize]byte
	isClient  bool
	current   *epochCipher
	previous  *epochCipher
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
		epoch: keys.Epoch,
		keys:  keys,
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

// SealPacket encrypts and authenticates an SCL payload into a wire packet.
func (cs *CipherState) SealPacket(flags byte, plaintext []byte) ([]byte, uint64, error) {
	cs.mu.Lock()
	ec := cs.current
	seq := ec.sendSeq
	ec.sendSeq++
	epoch := ec.epoch
	gcm := ec.sendGCM
	ivBase := ec.sendIV
	sid := cs.sessionID
	cs.mu.Unlock()

	out := make([]byte, WireHeaderSize, WireHeaderSize+len(plaintext)+16)
	copy(out[0:SessionIDSize], sid[:])
	binary.BigEndian.PutUint16(out[SessionIDSize:SessionIDSize+2], epoch)
	binary.BigEndian.PutUint64(out[SessionIDSize+2:SessionIDSize+10], seq)
	out[SessionIDSize+10] = flags

	nonce := buildNonce(ivBase, epoch, seq)
	out = gcm.Seal(out, nonce[:], plaintext, out[:WireHeaderSize])
	return out, seq, nil
}

// PeekSessionID extracts the 16-byte SessionID from a raw wire packet without mutating state.
func PeekSessionID(packet []byte) ([SessionIDSize]byte, error) {
	var sid [SessionIDSize]byte
	if len(packet) < WireOverhead {
		return sid, ErrShortPacket
	}
	copy(sid[:], packet[:SessionIDSize])
	return sid, nil
}

// OpenPacket verifies the AEAD tag, checks the anti-replay sliding window, and decrypts the SCL payload.
func (cs *CipherState) OpenPacket(packet []byte) (plaintext []byte, seq uint64, epoch uint16, flags byte, err error) {
	if len(packet) < WireOverhead {
		return nil, 0, 0, 0, ErrShortPacket
	}
	var gotSID [SessionIDSize]byte
	copy(gotSID[:], packet[:SessionIDSize])
	if gotSID != cs.sessionID {
		return nil, 0, 0, 0, ErrSessionMismatch
	}
	epoch = binary.BigEndian.Uint16(packet[SessionIDSize : SessionIDSize+2])
	seq = binary.BigEndian.Uint64(packet[SessionIDSize+2 : SessionIDSize+10])
	flags = packet[SessionIDSize+10]
	aad := packet[:WireHeaderSize]
	ct := packet[WireHeaderSize:]

	cs.mu.Lock()
	defer cs.mu.Unlock()

	var ec *epochCipher
	switch {
	case cs.current != nil && cs.current.epoch == epoch:
		ec = cs.current
	case cs.previous != nil && cs.previous.epoch == epoch:
		ec = cs.previous
	case cs.current != nil && epoch == cs.current.epoch+1:
		// Peer ratcheted first; advance seamlessly upon valid authentication.
		nextKeys, rErr := cs.current.keys.NextEpoch()
		if rErr != nil {
			return nil, 0, 0, 0, rErr
		}
		nextEC, rErr := newEpochCipher(nextKeys, cs.isClient)
		if rErr != nil {
			return nil, 0, 0, 0, rErr
		}
		nonce := buildNonce(nextEC.recvIV, epoch, seq)
		plain, openErr := nextEC.recvGCM.Open(nil, nonce[:], ct, aad)
		if openErr != nil {
			return nil, 0, 0, 0, openErr
		}
		if !nextEC.recvWin.CheckAndMark(seq) {
			return nil, 0, 0, 0, ErrReplayDetected
		}
		cs.previous = cs.current
		cs.current = nextEC
		return plain, seq, epoch, flags, nil
	default:
		return nil, 0, 0, 0, ErrUnknownEpoch
	}

	nonce := buildNonce(ec.recvIV, epoch, seq)
	plain, openErr := ec.recvGCM.Open(nil, nonce[:], ct, aad)
	if openErr != nil {
		return nil, 0, 0, 0, openErr
	}
	if !ec.recvWin.CheckAndMark(seq) {
		return nil, 0, 0, 0, ErrReplayDetected
	}
	return plain, seq, epoch, flags, nil
}
