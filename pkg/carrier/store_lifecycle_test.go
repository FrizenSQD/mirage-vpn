package carrier

import (
	"testing"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

func TestSessionStoreOwnershipLifecycle(t *testing.T) {
	id, err := mcrypto.GenerateServerIdentity()
	if err != nil {
		t.Fatal(err)
	}
	policy := shaper.MorphPolicy{}
	store := NewSessionStoreWithLimits(id, policy, time.Hour, 2, nil)
	defer store.CloseAll()
	one, err := store.Users.AddUser("one")
	if err != nil {
		t.Fatal(err)
	}
	two, err := store.Users.AddUser("two")
	if err != nil {
		t.Fatal(err)
	}
	sid := [mcrypto.SessionIDSize]byte{1}
	newSession := func() *session.Session {
		wire, _, err := mcrypto.ClientStartHandshake(id.PublicBundle(), sid, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, keys, gotID, _, err := mcrypto.ServerProcessHandshake(id, wire, nil)
		if err != nil {
			t.Fatal(err)
		}
		s, err := session.NewSession(gotID, keys, false, policy)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	initial := newSession()
	if !store.PutForUser(initial, one.ID, true, nil) {
		t.Fatal("could not store valid session")
	}
	collision := newSession()
	if store.PutForUser(collision, two.ID, true, nil) {
		t.Fatal("accepted a duplicate session identifier")
	}
	if owner, denied := store.sessionForAccess(sid, AuthVerdict{Allowed: true, HasUser: true, UserID: one.ID}); denied || owner != initial {
		t.Fatal("existing owner lost access")
	}
	if owner, denied := store.sessionForAccess(sid, AuthVerdict{Allowed: true, HasUser: true, UserID: two.ID}); !denied || owner != nil {
		t.Fatal("accepted the wrong owner")
	}
	if n := store.EvictExpired(time.Now().Add(2 * time.Hour)); n != 1 || len(store.sessionUser) != 0 {
		t.Fatalf("eviction must remove ownership too; evicted=%d owners=%d", n, len(store.sessionUser))
	}
	replacement := newSession()
	if !store.PutForUser(replacement, two.ID, true, nil) {
		t.Fatal("could not store successor")
	}
	store.deleteIfCurrent(initial)
	if store.Get(sid) != replacement {
		t.Fatal("stale close removed the replacement session")
	}
	if n := store.RevokeUser(two.ID); n != 1 || store.Get(sid) != nil {
		t.Fatalf("revoke left a session active, n=%d", n)
	}
	if store.PutForUser(newSession(), two.ID, true, nil) {
		t.Fatal("an already-revoked owner passed registration")
	}
}
