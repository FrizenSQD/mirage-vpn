package probe

import (
	"context"
	"fmt"
	"math"
	"time"
)

// TrialFunc executes a single probe transfer of sizeBytes in a given direction ("down" or "up").
// Implementations MUST use a per-chunk idle stall timeout (not a tiny total timeout) so slow links
// that keep making forward progress are NEVER misclassified as a DPI blackhole!
type TrialFunc func(ctx context.Context, direction string, sizeBytes int) bool

// ThresholdResult summarizes the discovered provider DPI blackhole limits.
type ThresholdResult struct {
	HasDownlinkLimit   bool `json:"has_downlink_limit"`
	DownlinkThreshold  int  `json:"downlink_threshold"`
	SafeDownlinkBudget int  `json:"safe_downlink_budget"`

	HasUplinkLimit   bool `json:"has_uplink_limit"`
	UplinkThreshold  int  `json:"uplink_threshold"`
	SafeUplinkBudget int  `json:"safe_uplink_budget"`

	Asymmetric         bool `json:"asymmetric"`
	RecommendKeepAlive bool `json:"recommend_keepalive"`
	ProbesExecuted     int  `json:"probes_executed"`
}

// Config controls binary search boundaries, per-chunk stall detection, and retry resilience.
type Config struct {
	MinBytes       int           // Lower bound (default 4096)
	MaxBytes       int           // Upper bound (default 131072 = 128 KB)
	Precision      int           // Stop binary search once hi-lo <= Precision (default 2048)
	SafetyMargin   float64       // Fraction subtracted from measured threshold (default 0.20)
	RetriesPerStep int           // Consecutive failures required before classifying a size as blocked (default 2)
	StallTimeout   time.Duration // Per-chunk idle silence timeout to distinguish blackhole from slow link (default 2s)
	MaxTrialTime   time.Duration // Generous total cap per trial so slow 3G/LTE links finish cleanly (default 15s)
}

func DefaultConfig() Config {
	return Config{
		MinBytes:       4096,
		MaxBytes:       131072,
		Precision:      2048,
		SafetyMargin:   0.20,
		RetriesPerStep: 2,
		StallTimeout:   2 * time.Second,
		MaxTrialTime:   15 * time.Second,
	}
}

// DiscoverThresholds runs directional binary search ("down" and "up") with retry resilience
// against transient packet loss. A size is classified as blocked ONLY if all RetriesPerStep attempts fail.
func DiscoverThresholds(ctx context.Context, cfg Config, trial TrialFunc) ThresholdResult {
	if cfg.MinBytes <= 0 {
		cfg.MinBytes = 4096
	}
	if cfg.MaxBytes < cfg.MinBytes*2 {
		cfg.MaxBytes = 131072
	}
	if cfg.Precision <= 0 {
		cfg.Precision = 2048
	}
	if cfg.SafetyMargin <= 0 || cfg.SafetyMargin >= 0.5 {
		cfg.SafetyMargin = 0.20
	}
	if cfg.RetriesPerStep <= 0 {
		cfg.RetriesPerStep = 2
	}

	res := ThresholdResult{}

	// runWithRetry prevents a single transient packet drop from corrupting binary search.
	runWithRetry := func(dir string, size int) bool {
		for attempt := 0; attempt < cfg.RetriesPerStep; attempt++ {
			if ctx.Err() != nil {
				return false
			}
			res.ProbesExecuted++
			if trial(ctx, dir, size) {
				return true
			}
		}
		return false
	}

	searchDir := func(dir string) (hasLimit bool, threshold int, safe int) {
		if runWithRetry(dir, cfg.MaxBytes) {
			return false, 0, cfg.MaxBytes
		}
		if !runWithRetry(dir, cfg.MinBytes) {
			return true, cfg.MinBytes, int(float64(cfg.MinBytes) * (1.0 - cfg.SafetyMargin))
		}

		lo := cfg.MinBytes
		hi := cfg.MaxBytes
		for hi-lo > cfg.Precision {
			if ctx.Err() != nil {
				break
			}
			mid := lo + (hi-lo)/2
			if runWithRetry(dir, mid) {
				lo = mid
			} else {
				hi = mid
			}
		}
		est := (lo + hi) / 2
		safeBudget := int(math.Floor(float64(lo) * (1.0 - cfg.SafetyMargin)))
		if safeBudget < 3072 {
			safeBudget = 3072
		}
		return true, est, safeBudget
	}

	res.HasDownlinkLimit, res.DownlinkThreshold, res.SafeDownlinkBudget = searchDir("down")
	res.HasUplinkLimit, res.UplinkThreshold, res.SafeUplinkBudget = searchDir("up")
	res.Asymmetric = res.HasDownlinkLimit != res.HasUplinkLimit ||
		(res.HasDownlinkLimit && res.HasUplinkLimit && absInt(res.DownlinkThreshold-res.UplinkThreshold) > 6144)
	res.RecommendKeepAlive = !res.HasDownlinkLimit && !res.HasUplinkLimit
	return res
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (r ThresholdResult) Summary() string {
	if r.RecommendKeepAlive {
		return fmt.Sprintf("no-blackhole (tested up to %dB in %d probes -> Keep-Alive/H2 recommended)", r.SafeDownlinkBudget, r.ProbesExecuted)
	}
	return fmt.Sprintf("downLimit=%v(~%dB -> safe %dB) | upLimit=%v(~%dB -> safe %dB) | asym=%v (%d probes)",
		r.HasDownlinkLimit, r.DownlinkThreshold, r.SafeDownlinkBudget,
		r.HasUplinkLimit, r.UplinkThreshold, r.SafeUplinkBudget,
		r.Asymmetric, r.ProbesExecuted)
}
