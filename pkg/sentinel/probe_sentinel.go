package sentinel

import (
	"encoding/json"
	"net"
	"sync"
	"time"
)

// ProbeKind classifies suspicious active-probing events observed by SilentMirror.
type ProbeKind string

const (
	ProbeGarbage      ProbeKind = "malformed_garbage_400"
	ProbeForgedCookie ProbeKind = "forged_cookie_405"
	ProbeReplayAttack ProbeKind = "replay_token_405"
	ProbeRevokedUser  ProbeKind = "revoked_user_405"
)

// MigrateHint is pushed proactively to all active clients via FrameMigrateHint
// BEFORE an ISP/censor blocks the currently probed server IP or domain!
type MigrateHint struct {
	Reason          string   `json:"reason"`
	ThreatLevel     string   `json:"threat_level"` // elevated | imminent_block
	BackupEndpoints []string `json:"backup_endpoints"`
	BackupDomains   []string `json:"backup_domains"`
	ObservedProbes  int      `json:"observed_probes"`
	DistinctProbers int      `json:"distinct_probers"`
	IssuedAtUnix    int64    `json:"issued_at_unix"`
}

func (m MigrateHint) Marshal() ([]byte, error) {
	return json.Marshal(m)
}

func UnmarshalMigrateHint(data []byte) (MigrateHint, error) {
	var m MigrateHint
	err := json.Unmarshal(data, &m)
	return m, err
}

type probeEvent struct {
	at   time.Time
	ip   string
	kind ProbeKind
}

// Config configures the active-probing early-warning detector.
type Config struct {
	Window              time.Duration // Sliding observation window (default 60s)
	BurstThreshold      int           // Total weighted suspicious probes to trigger early warning (default 6)
	DistinctIPThreshold int           // Unique probing source IPs indicating distributed censor scan (default 3)
	Cooldown            time.Duration // Minimum interval between broadcast migration alerts (default 120s)
	BackupEndpoints     []string      // Standby server/relay endpoints announced to clients
	BackupDomains       []string      // Standby decoy/SNI domains
}

func DefaultConfig(backupEndpoints, backupDomains []string) Config {
	return Config{
		Window:              60 * time.Second,
		BurstThreshold:      6,
		DistinctIPThreshold: 3,
		Cooldown:            120 * time.Second,
		BackupEndpoints:     backupEndpoints,
		BackupDomains:       backupDomains,
	}
}

// ProbeSentinel watches SilentMirror anomalies and warns clients to migrate proactively before IP blocking.
type ProbeSentinel struct {
	mu       sync.Mutex
	cfg      Config
	events   []probeEvent
	lastWarn time.Time
	onAlert  func(hint MigrateHint)
}

func New(cfg Config, onAlert func(hint MigrateHint)) *ProbeSentinel {
	if cfg.Window <= 0 {
		cfg.Window = 60 * time.Second
	}
	if cfg.BurstThreshold <= 0 {
		cfg.BurstThreshold = 6
	}
	if cfg.DistinctIPThreshold <= 0 {
		cfg.DistinctIPThreshold = 3
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 120 * time.Second
	}
	return &ProbeSentinel{
		cfg:     cfg,
		onAlert: onAlert,
	}
}

// RecordProbe ingests a suspicious probe from remoteAddr and triggers early-warning migration if thresholds are crossed.
func (ps *ProbeSentinel) RecordProbe(remoteAddr string, kind ProbeKind, now time.Time) (triggered bool, hint MigrateHint) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}

	ps.mu.Lock()
	ps.events = append(ps.events, probeEvent{at: now, ip: host, kind: kind})

	// Prune events outside sliding window.
	cutoff := now.Add(-ps.cfg.Window)
	keep := ps.events[:0]
	distinct := make(map[string]struct{})
	weightedScore := 0
	for _, ev := range ps.events {
		if !ev.at.Before(cutoff) {
			keep = append(keep, ev)
			distinct[ev.ip] = struct{}{}
			switch ev.kind {
			case ProbeReplayAttack:
				weightedScore += 3 // Replaying a captured real token is an almost certain active censor probe!
			case ProbeForgedCookie:
				weightedScore += 2
			default:
				weightedScore += 1
			}
		}
	}
	ps.events = keep

	shouldWarn := (weightedScore >= ps.cfg.BurstThreshold || len(distinct) >= ps.cfg.DistinctIPThreshold) &&
		(ps.lastWarn.IsZero() || now.Sub(ps.lastWarn) >= ps.cfg.Cooldown)

	if shouldWarn {
		ps.lastWarn = now
		level := "elevated"
		if len(distinct) >= ps.cfg.DistinctIPThreshold || kind == ProbeReplayAttack {
			level = "imminent_block"
		}
		hint = MigrateHint{
			Reason:          string(kind),
			ThreatLevel:     level,
			BackupEndpoints: append([]string(nil), ps.cfg.BackupEndpoints...),
			BackupDomains:   append([]string(nil), ps.cfg.BackupDomains...),
			ObservedProbes:  len(ps.events),
			DistinctProbers: len(distinct),
			IssuedAtUnix:    now.Unix(),
		}
		cb := ps.onAlert
		ps.mu.Unlock()
		if cb != nil {
			cb(hint)
		}
		return true, hint
	}
	ps.mu.Unlock()
	return false, MigrateHint{}
}
