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
	if !VerifyStealthToken(psk, "sub16k-http", tok[:], now.Add(25*time.Second), cache) {
		t.Fatal("expected valid token to pass")
	}
	if VerifyStealthToken(psk, "sub16k-http", tok[:], now.Add(26*time.Second), cache) {
		t.Fatal("expected replayed token to be rejected")
	}
	tok2, _ := GenerateStealthToken(psk, "tls-mimic", now)
	if VerifyStealthToken(psk, "sub16k-http", tok2[:], now, cache) {
		t.Fatal("expected mismatched carrier tag to be rejected")
	}
	// v4.0: ±5 minute native clock-skew tolerance (60s buckets, ±5 buckets).
	tokSkew, _ := GenerateStealthToken(psk, "sub16k-http", now.Add(-4*time.Minute))
	if !VerifyStealthToken(psk, "sub16k-http", tokSkew[:], now, cache) {
		t.Fatal("expected token within ±5m clock skew window to be accepted")
	}
	tok3, _ := GenerateStealthToken(psk, "sub16k-http", now.Add(-7*time.Minute))
	if VerifyStealthToken(psk, "sub16k-http", tok3[:], now, cache) {
		t.Fatal("expected expired token (>5m skew) to be rejected")
	}

	// Verify UDP route tags are unlinkable across packets of the same session.
	var sid [SessionIDSize]byte
	_, _ = rand.Read(sid[:])
	r1, _ := MaskUDPSessionRoute(psk, sid)
	r2, _ := MaskUDPSessionRoute(psk, sid)
	if bytes.Equal(r1[:], r2[:]) || bytes.Contains(r1[:], sid[:]) {
		t.Fatal("UDP session route leaked cleartext SessionID or was deterministic")
	}
	got1, err := UnmaskUDPSessionRoute(psk, r1[:])
	if err != nil || got1 != sid {
		t.Fatalf("UnmaskUDPSessionRoute failed: %v", err)
	}
}

func TestHybridPQHandshakeHeaderProtectionUnlinkabilityAndRatcheting(t *testing.T) {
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
	cMeta := []byte(`{"client":"mirage-v2","caps":["stss","pq","hp"]}`)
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
	if !bytes.Equal(cliKeys.C2SKey, srvKeys.C2SKey) || !bytes.Equal(cliKeys.HeaderKey, srvKeys.HeaderKey) {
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

	// Verify ZERO cleartext SessionID or common prefix across packets of the same session!
	p0, _, _ := cCipher.SealPacket(0x01, []byte("identical-payload"))
	p1, _, _ := cCipher.SealPacket(0x01, []byte("identical-payload"))
	p2, _, _ := cCipher.SealPacket(0x01, []byte("identical-payload"))
	if bytes.Contains(p0, sid[:]) || bytes.Contains(p1, sid[:]) {
		t.Fatal("CRITICAL: cleartext SessionID found inside wire packet!")
	}
	if bytes.Equal(p0[:4], p1[:4]) || bytes.Equal(p1[:4], p2[:4]) {
		t.Fatal("CRITICAL: wire packets share a predictable prefix!")
	}

	// Verify SessionID binding in AAD: a different SessionID must fail authentication!
	var wrongSID [SessionIDSize]byte
	_, _ = rand.Read(wrongSID[:])
	wrongCipher, _ := NewCipherState(wrongSID, srvKeys, false)
	if _, _, _, _, err := wrongCipher.OpenPacket(p0); err == nil {
		t.Fatal("expected packet to fail authentication under wrong implicit SessionID AAD")
	}

	// Deliver out of order: p2, p0, p1.
	for idx, pkt := range [][]byte{p2, p0, p1} {
		plain, _, _, _, err := sCipher.OpenPacket(pkt)
		if err != nil || string(plain) != "identical-payload" {
			t.Fatalf("OpenPacket #%d failed: plain=%q err=%v", idx, plain, err)
		}
	}
	if _, _, _, _, err := sCipher.OpenPacket(p1); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Client ratchets to Epoch 1; server advances seamlessly on Epoch 1 packet.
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
