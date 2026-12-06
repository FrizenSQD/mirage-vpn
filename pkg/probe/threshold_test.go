package probe

import (
	"context"
	"testing"
)

func TestBinaryThresholdDiscoveryAcross4ISPProfiles(t *testing.T) {
	ctx := context.Background()
	cfg := DefaultConfig()

	// Case 1: Classic Russian TSPU 16KB symmetric blackhole.
	r1 := DiscoverThresholds(ctx, cfg, func(_ context.Context, _ string, size int) bool {
		return size <= 16384
	})
	if !r1.HasDownlinkLimit || !r1.HasUplinkLimit || r1.RecommendKeepAlive {
		t.Fatalf("expected symmetric limit detection: %+v", r1)
	}
	if r1.SafeDownlinkBudget >= 16384 || r1.SafeDownlinkBudget < 10000 {
		t.Fatalf("expected ~20%% below 16KB safe budget (~12-13KB), got %d", r1.SafeDownlinkBudget)
	}
	t.Logf("[ISP 1 - 16KB Sym]       %s", r1.Summary())

	// Case 2: Non-standard 28KB ISP blackhole (hardcoded 16KB would waste 2x connections!).
	r2 := DiscoverThresholds(ctx, cfg, func(_ context.Context, _ string, size int) bool {
		return size <= 28672
	})
	if !r2.HasDownlinkLimit || r2.SafeDownlinkBudget < 20000 || r2.SafeDownlinkBudget >= 28672 {
		t.Fatalf("expected dynamic ~22KB budget for 28KB ISP, got %d", r2.SafeDownlinkBudget)
	}
	t.Logf("[ISP 2 - 28KB Custom]    %s", r2.Summary())

	// Case 3: Asymmetric ISP (blocks downlink at 20KB, does NOT touch uplink at all!).
	r3 := DiscoverThresholds(ctx, cfg, func(_ context.Context, dir string, size int) bool {
		if dir == "down" {
			return size <= 20480
		}
		return true // Uplink unlimited!
	})
	if !r3.HasDownlinkLimit || r3.HasUplinkLimit || !r3.Asymmetric {
		t.Fatalf("expected asymmetric downlink-only limit detection: %+v", r3)
	}
	if r3.SafeUplinkBudget != cfg.MaxBytes {
		t.Fatalf("uplink should not be fragmented when unlimited, got %d", r3.SafeUplinkBudget)
	}
	t.Logf("[ISP 3 - Down-Only 20KB] %s", r3.Summary())

	// Case 4: Clean ISP (no saturation blackhole) -> fast-path finishes in just 2 probes and recommends Keep-Alive!
	r4 := DiscoverThresholds(ctx, cfg, func(_ context.Context, _ string, _ int) bool {
		return true
	})
	if !r4.RecommendKeepAlive || r4.ProbesExecuted != 2 {
		t.Fatalf("expected 2-probe fast-path Keep-Alive recommendation, got %+v", r4)
	}
	t.Logf("[ISP 4 - Clean ISP]      %s", r4.Summary())
}
