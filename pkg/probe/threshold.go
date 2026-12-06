package probe

import (
	"context"
	"fmt"
	"math"
)

// TrialFunc executes a single probe transfer of sizeBytes in a given direction ("down" or "up").
// Returns true if the full transfer completed cleanly without blackhole/timeout/RST, false if blocked.
type TrialFunc func(ctx context.Context, direction string, sizeBytes int) bool

// ThresholdResult summarizes the discovered provider DPI blackhole limits for a specific path/SNI/port.
type ThresholdResult struct {
	HasDownlinkLimit   bool `json:"has_downlink_limit"`
	DownlinkThreshold  int  `json:"downlink_threshold"`
	SafeDownlinkBudget int  `json:"safe_downlink_budget"` // 20% safety margin below measured limit

	HasUplinkLimit   bool `json:"has_uplink_limit"`
	UplinkThreshold  int  `json:"uplink_threshold"`
	SafeUplinkBudget int  `json:"safe_uplink_budget"` // 20% safety margin below measured limit

	Asymmetric         bool `json:"asymmetric"`          // e.g. ISP throttles/drops downlink only, uplink unlimited!
	RecommendKeepAlive bool `json:"recommend_keepalive"` // True when no blackhole exists up to MaxProbeBytes
	ProbesExecuted     int  `json:"probes_executed"`
}

// Config controls binary search boundaries for active ISP threshold discovery.
type Config struct {
	MinBytes     int     // Lower bound (default 4096)
	MaxBytes     int     // Upper bound (default 131072 = 128 KB)
	Precision    int     // Stop binary search once hi-lo <= Precision (default 2048)
	SafetyMargin float64 // Fraction subtracted from measured threshold (default 0.20 = 20% below limit!)
}

func DefaultConfig() Config {
	return Config{
		MinBytes:     4096,
		MaxBytes:     131072,
		Precision:    2048,
		SafetyMargin: 0.20,
	}
}

// DiscoverThresholds runs directional binary search ("down" and "up") instead of hardcoding 16 KB.
// Algorithm:
//  1. Fast-path probe at MaxBytes (128 KB). If it passes -> ISP has NO sub-128KB blackhole -> enable Keep-Alive!
//  2. If MaxBytes stalls/drops -> binary search [MinBytes .. MaxBytes] in ~6 probes to pinpoint the exact threshold.
//  3. Set SafeBudget = floor(threshold * (1 - 0.20)). If uplink has no limit while downlink does, uplink is NOT fragmented!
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

	res := ThresholdResult{}

	searchDir := func(dir string) (hasLimit bool, threshold int, safe int) {
		// Fast-path check at ceiling: avoids unnecessary probing on clean ISPs.
		res.ProbesExecuted++
		if trial(ctx, dir, cfg.MaxBytes) {
			return false, 0, cfg.MaxBytes
		}

		// Verify lower bound passes.
		res.ProbesExecuted++
		if !trial(ctx, dir, cfg.MinBytes) {
			// Even 4KB failed: use minimum defensive ceiling.
			return true, cfg.MinBytes, int(float64(cfg.MinBytes) * (1.0 - cfg.SafetyMargin))
		}

		lo := cfg.MinBytes
		hi := cfg.MaxBytes
		for hi-lo > cfg.Precision {
			if ctx.Err() != nil {
				break
			}
			mid := lo + (hi-lo)/2
			res.ProbesExecuted++
			if trial(ctx, dir, mid) {
				lo = mid
			} else {
				hi = mid
			}
		}
		// Threshold sits near (lo+hi)/2; use lo as conservative passing bound and subtract 20% safety margin.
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
