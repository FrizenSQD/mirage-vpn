package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestUserRegistryMultiUserUnlinkabilityAndInstantRevocation(t *testing.T) {
	groupPSK := make([]byte, 32)
	_, _ = rand.Read(groupPSK)

	reg := NewUserRegistry()
	alice, err := reg.AddUser("alice")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := reg.AddUser("bob")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1770000500, 0)
	cache := NewReplayCache()

	// 1. Alice generates two tokens -> they MUST look completely unrelated on the wire!
	tA1, err := GenerateUserStealthToken(groupPSK, alice.ID, alice.Secret, "h2-utls", now)
	if err != nil {
		t.Fatal(err)
	}
	tA2, err := GenerateUserStealthToken(groupPSK, alice.ID, alice.Secret, "h2-utls", now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(tA1[:], tA2[:]) || bytes.Contains(tA1[:], alice.ID[:]) {
		t.Fatal("user stealth tokens leaked cleartext UserID or were linkable")
	}

	// 2. O(1) verification resolves Alice cleanly, rejects replay.
	uid, ok, rev := VerifyUserStealthToken(groupPSK, reg, "h2-utls", tA1[:], now, cache)
	if !ok || rev || uid != alice.ID {
		t.Fatalf("expected Alice valid, got uid=%x ok=%v rev=%v", uid, ok, rev)
	}
	if _, okReplay, _ := VerifyUserStealthToken(groupPSK, reg, "h2-utls", tA1[:], now, cache); okReplay {
		t.Fatal("expected replayed user token to be rejected")
	}

	// 3. Revoke Alice -> next token MUST be rejected immediately with revoked=true, while Bob still works!
	if err := reg.Revoke(alice.ID); err != nil {
		t.Fatal(err)
	}
	_, okAfterRev, revAfter := VerifyUserStealthToken(groupPSK, reg, "h2-utls", tA2[:], now, cache)
	if okAfterRev || !revAfter {
		t.Fatalf("expected revoked Alice token to fail with revoked=true, got ok=%v rev=%v", okAfterRev, revAfter)
	}

	tB, _ := GenerateUserStealthToken(groupPSK, bob.ID, bob.Secret, "h2-utls", now)
	uidB, okB, revB := VerifyUserStealthToken(groupPSK, reg, "h2-utls", tB[:], now, cache)
	if !okB || revB || uidB != bob.ID {
		t.Fatalf("expected Bob to remain active after Alice revocation, got ok=%v rev=%v", okB, revB)
	}
	t.Logf("Multi-user registry verified: Alice revoked cleanly, Bob active, tokens unlinkable")
}
