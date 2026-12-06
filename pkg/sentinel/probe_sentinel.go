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

// MigrateHint is pushed proactively to active clients via FrameMigrateHint.
type MigrateHint struct {
	Reason          string   `json:"reason"`
	ThreatLevel     string   `json:"threat_level"` // imminent_block (confirmed in-path replay) | operator_manual
	BackupEndpoints []string `json:"backup_endpoints"`
	BackupDomains   []string `json:"backup_domains"`
	ObservedReplays int      `json:"observed_replays"`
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
//
// ANTI-ORACLE DESIGN (v3.1):
//   Anyone on the internet (including a censor hunting for backup IPs!) can send 400 garbage or 405 forged cookies
//   from 3 IPs. Therefore, automatic client migration triggers ONLY on confirmed `ProbeReplayAttack`
//   (replaying a genuine previously captured StealthToken — proof of an active in-path MITM/DPI censor!).
//   Random 400/405 scans are counted for operator telemetry only and NEVER reveal backup endpoints automatically.
type Config struct {
	Window          time.Duration // Sliding observation window (default 60s)
	ReplayThreshold int           // Confirmed in-path token replays required to trigger migration (default 2)
	Cooldown        time.Duration // Minimum interval between broadcast migration alerts (default 120s)
	BackupEndpoints []string
	BackupDomains   []string
}

func DefaultConfig(backupEndpoints, backupDomains []string) Config {
	return Config{
		Window:          60 * time.Second,
		ReplayThreshold: 2,
		Cooldown:        120 * time.Second,
		BackupEndpoints: backupEndpoints,
		BackupDomains:   backupDomains,
	}
}

// ProbeSentinel watches SilentMirror anomalies and warns clients ONLY upon confirmed in-path replay attacks
// (preventing unauthenticated external scanners from triggering a migration oracle to harvest backup IPs).
type ProbeSentinel struct {
	mu          sync.Mutex
	cfg         Config
	events      []probeEvent
	lastWarn    time.Time
	total400405 int
	onAlert     func(hint MigrateHint)
}

func New(cfg Config, onAlert func(hint MigrateHint)) *ProbeSentinel {
	if cfg.Window <= 0 {
		cfg.Window = 60 * time.Second
	}
	if cfg.ReplayThreshold <= 0 {
		cfg.ReplayThreshold = 2
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 120 * time.Second
	}
	return &ProbeSentinel{
		cfg:     cfg,
		onAlert: onAlert,
	}
}

// Snapshot returns current probe telemetry for the server Admin API (/v1/sentinel).
type TelemetrySnapshot struct {
	TotalUnauth400405 int `json:"total_unauth_400_405"`
	RecentReplays     int `json:"recent_confirmed_replays"`
}

func (ps *ProbeSentinel) Snapshot() TelemetrySnapshot {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return TelemetrySnapshot{
		TotalUnauth400405: ps.total400405,
		RecentReplays:     len(ps.events),
	}
}

// RecordProbe ingests an anomaly event. Unauthenticated 400/405 scans are logged for telemetry only;
// ONLY confirmed in-path ProbeReplayAttack events can trigger automated FrameMigrateHint!
func (ps *ProbeSentinel) RecordProbe(remoteAddr string, kind ProbeKind, now time.Time) (triggered bool, hint MigrateHint) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}

	ps.mu.Lock()
	if kind != ProbeReplayAttack {
		ps.total400405++
		ps.mu.Unlock()
		return false, MigrateHint{}
	}

	ps.events = append(ps.events, probeEvent{at: now, ip: host, kind: kind})

	cutoff := now.Add(-ps.cfg.Window)
	keep := ps.events[:0]
	distinct := make(map[string]struct{})
	for _, ev := range ps.events {
		if !ev.at.Before(cutoff) {
			keep = append(keep, ev)
			distinct[ev.ip] = struct{}{}
		}
	}
	ps.events = keep

	shouldWarn := len(ps.events) >= ps.cfg.ReplayThreshold &&
		(ps.lastWarn.IsZero() || now.Sub(ps.lastWarn) >= ps.cfg.Cooldown)

	if shouldWarn {
		ps.lastWarn = now
		hint = MigrateHint{
			Reason:          string(ProbeReplayAttack),
			ThreatLevel:     "imminent_block",
			BackupEndpoints: append([]string(nil), ps.cfg.BackupEndpoints...),
			BackupDomains:   append([]string(nil), ps.cfg.BackupDomains...),
			ObservedReplays: len(ps.events),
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
