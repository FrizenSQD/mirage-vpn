package sentinel

import (
	"fmt"
	"testing"
	"time"
)

func TestProbeSentinelResistsForgedCookieOracleAndTriggersOnlyOnInPathReplay(t *testing.T) {
	var received []MigrateHint
	cfg := DefaultConfig([]string{"relay-b.example.net:443", "relay-c.example.net:443"}, []string{"cdn2.example.net"})
	cfg.Cooldown = 10 * time.Second
	ps := New(cfg, func(h MigrateHint) {
		received = append(received, h)
	})

	t0 := time.Unix(1770000000, 0)

	// Censor sends 25 unauthenticated forged cookies & garbage probes from 25 distinct IPs trying to harvest backup IPs!
	for i := 0; i < 25; i++ {
		ip := fmt.Sprintf("198.51.100.%d:41000", i+1)
		if trig, _ := ps.RecordProbe(ip, ProbeForgedCookie, t0.Add(time.Duration(i)*time.Second)); trig {
			t.Fatal("ORACLE LEAK: unauthenticated forged cookies triggered backup migration!")
		}
		if trig, _ := ps.RecordProbe(ip, ProbeGarbage, t0.Add(time.Duration(i)*time.Second)); trig {
			t.Fatal("ORACLE LEAK: garbage probes triggered backup migration!")
		}
	}
	if len(received) != 0 {
		t.Fatalf("expected 0 alerts on unauthenticated probes, got %d", len(received))
	}

	// Only confirmed in-path replay attacks (valid HMAC with already-seen nonce) trigger proactive migration!
	if trig, _ := ps.RecordProbe("203.0.113.7:52000", ProbeReplayAttack, t0.Add(30*time.Second)); trig {
		t.Fatal("should wait for ReplayThreshold=2")
	}
	trig, hint := ps.RecordProbe("203.0.113.8:52001", ProbeReplayAttack, t0.Add(32*time.Second))
	if !trig || hint.ThreatLevel != "imminent_block" || hint.ObservedReplays != 2 {
		t.Fatalf("expected imminent_block MigrateHint after 2 confirmed replays, got trig=%v hint=%+v", trig, hint)
	}
	t.Logf("ProbeSentinel anti-oracle verified: 50 forged/garbage probes ignored; 2 confirmed in-path replays triggered alert")
}
