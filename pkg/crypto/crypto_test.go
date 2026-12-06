package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestStealthTokenAndReplayProtection(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	now := time.Unix(1770000000, 0)
	cache := NewReplayCache()

	tok, err := GenerateStealthToken(psk, "sub16k-http", now)
	if err != nil {
		t.Fatalf("GenerateStealthToken: %v", err)
	}
	// Valid within skew window (+25s).
	if !VerifyStealthToken(psk, "sub16k-http", tok[:], now.Add(25*time.Second), cache) {
		t.Fatal("expected valid token to pass")
	}
	// Replay must be rejected!
	if VerifyStealthToken(psk, "sub16k-http", tok[:], now.Add(26*time.Second), cache) {
		t.Fatal("expected replayed token to be rejected")
	}
	// Wrong carrier tag must be rejected.
	tok2, _ := GenerateStealthToken(psk, "tls-mimic", now)
	if VerifyStealthToken(psk, "sub16k-http", tok2[:], now, cache) {
		t.Fatal("expected mismatched carrier tag to be rejected")
	}
	// Expired token (>60s) must be rejected.
	tok3, _ := GenerateStealthToken(psk, "sub16k-http", now.Add(-120*time.Second))
	if VerifyStealthToken(psk, "sub16k-http", tok3[:], now, cache) {
		t.Fatal("expected expired token to be rejected")
	}
}

func TestHybridPQHandshakeAndRatcheting(t *testing.T) {
	srvID, err := GenerateServerIdentity()
	if err != nil {
		t.Fatalf("GenerateServerIdentity: %v", err)
	}
	cfg := srvID.ExportConfig()
	reloadedID, err := ParseServerIdentity(cfg)
	if err != nil {
		t.Fatalf("ParseServerIdentity: %v", err)
	}
	pub := reloadedID.PublicBundle()

	var sid [SessionIDSize]byte
	_, _ = rand.Read(sid[:])
	cMeta := []byte(`{"client":"mirage-v1","caps":["stss","pq"]}`)
	sMeta := []byte(`{"policy_id":1,"budget":11200}`)

	initWire, cState, err := ClientStartHandshake(pub, sid, cMeta)
	if err != nil {
		t.Fatalf("ClientStartHandshake: %v", err)
	}
	acceptWire, srvKeys, gotSID, gotCMeta, err := ServerProcessHandshake(reloadedID, initWire, sMeta)
	if err != nil {
		t.Fatalf("ServerProcessHandshake: %v", err)
	}
	if gotSID != sid || !bytes.Equal(gotCMeta, cMeta) {
		t.Fatalf("sessionID or clientMeta mismatch")
	}
	cliKeys, gotSMeta, err := ClientFinishHandshake(cState, acceptWire)
	if err != nil {
		t.Fatalf("ClientFinishHandshake: %v", err)
	}
	if !bytes.Equal(gotSMeta, sMeta) {
		t.Fatalf("serverMeta mismatch")
	}
	if !bytes.Equal(cliKeys.C2SKey, srvKeys.C2SKey) || !bytes.Equal(cliKeys.EntropyKey, srvKeys.EntropyKey) {
		t.Fatalf("derived keys mismatch between client and server")
	}

	cCipher, err := NewCipherState(sid, cliKeys, true)
	if err != nil {
		t.Fatalf("NewCipherState client: %v", err)
	}
	sCipher, err := NewCipherState(sid, srvKeys, false)
	if err != nil {
		t.Fatalf("NewCipherState server: %v", err)
	}

	// Out-of-order multi-carrier packets.
	p0, _, _ := cCipher.SealPacket(0x01, []byte("packet-0"))
	p1, _, _ := cCipher.SealPacket(0x01, []byte("packet-1"))
	p2, _, _ := cCipher.SealPacket(0x01, []byte("packet-2"))

	// Deliver out of order: p2, p0, p1.
	for idx, pkt := range [][]byte{p2, p0, p1} {
		plain, _, _, _, err := sCipher.OpenPacket(pkt)
		if err != nil {
			t.Fatalf("OpenPacket #%d failed: %v", idx, err)
		}
		if len(plain) == 0 {
			t.Fatalf("empty plaintext")
		}
	}
	// Replaying p1 must fail.
	if _, _, _, _, err := sCipher.OpenPacket(p1); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Client ratchets to Epoch 1; server seamlessly advances on receiving Epoch 1 packet.
	ep, err := cCipher.Ratchet()
	if err != nil || ep != 1 {
		t.Fatalf("Ratchet failed: ep=%d err=%v", ep, err)
	}
	pEpoch1, _, _ := cCipher.SealPacket(0x02, []byte("post-rekey-payload"))
	plain, _, gotEp, _, err := sCipher.OpenPacket(pEpoch1)
	if err != nil || gotEp != 1 || string(plain) != "post-rekey-payload" {
		t.Fatalf("epoch ratchet open failed: gotEp=%d plain=%q err=%v", gotEp, plain, err)
	}
}
