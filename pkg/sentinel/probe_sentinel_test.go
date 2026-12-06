package sentinel

import (
	"testing"
	"time"
)

func TestProbeSentinelTriggersProactiveMigrationOnDistributedScanAndReplay(t *testing.T) {
	var received []MigrateHint
	cfg := DefaultConfig([]string{"relay-b.example.net:443", "relay-c.example.net:443"}, []string{"cdn2.example.net"})
	cfg.Cooldown = 10 * time.Second
	ps := New(cfg, func(h MigrateHint) {
		received = append(received, h)
	})

	t0 := time.Unix(1770000000, 0)
	// Two normal random scanners -> should NOT trigger premature migration yet.
	if trig, _ := ps.RecordProbe("198.51.100.1:41000", ProbeGarbage, t0); trig {
		t.Fatal("should not trigger on single garbage probe")
	}
	if trig, _ := ps.RecordProbe("198.51.100.2:41001", ProbeGarbage, t0.Add(2*time.Second)); trig {
		t.Fatal("should not trigger on 2 distinct garbage probes")
	}

	// 3rd distinct scanner IP + replay attack -> MUST trigger proactive migration BEFORE IP gets blocked!
	trig, hint := ps.RecordProbe("203.0.113.7:52000", ProbeReplayAttack, t0.Add(5*time.Second))
	if !trig || hint.ThreatLevel != "imminent_block" || len(hint.BackupEndpoints) != 2 {
		t.Fatalf("expected imminent_block MigrateHint, got trig=%v hint=%+v", trig, hint)
	}
	if len(received) != 1 {
		t.Fatalf("expected 1 callback delivery, got %d", len(received))
	}

	// Inside cooldown window -> must not flood duplicate alerts.
	if trig2, _ := ps.RecordProbe("203.0.113.8:52001", ProbeReplayAttack, t0.Add(7*time.Second)); trig2 {
		t.Fatal("expected cooldown to suppress duplicate alert")
	}
	t.Logf("ProbeSentinel proactive alert verified: level=%s distinct=%d backups=%v",
		hint.ThreatLevel, hint.DistinctProbers, hint.BackupEndpoints)
}
