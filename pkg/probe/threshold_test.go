package probe

import (
	"context"
	"testing"
)

func TestBinaryThresholdDiscoveryAndTransientDropResilience(t *testing.T) {
	ctx := context.Background()
	cfg := DefaultConfig()

	// Case 1: Classic 16KB symmetric blackhole.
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

	// Case 2: Non-standard 28KB ISP blackhole.
	r2 := DiscoverThresholds(ctx, cfg, func(_ context.Context, _ string, size int) bool {
		return size <= 28672
	})
	if !r2.HasDownlinkLimit || r2.SafeDownlinkBudget < 20000 || r2.SafeDownlinkBudget >= 28672 {
		t.Fatalf("expected dynamic ~22KB budget for 28KB ISP, got %d", r2.SafeDownlinkBudget)
	}
	t.Logf("[ISP 2 - 28KB Custom]    %s", r2.Summary())

	// Case 3: Asymmetric ISP (blocks downlink at 20KB, uplink unlimited).
	r3 := DiscoverThresholds(ctx, cfg, func(_ context.Context, dir string, size int) bool {
		if dir == "down" {
			return size <= 20480
		}
		return true
	})
	if !r3.HasDownlinkLimit || r3.HasUplinkLimit || !r3.Asymmetric || r3.SafeUplinkBudget != cfg.MaxBytes {
		t.Fatalf("expected asymmetric downlink-only limit: %+v", r3)
	}
	t.Logf("[ISP 3 - Down-Only 20KB] %s", r3.Summary())

	// Case 4: Clean ISP with a TRANSIENT packet drop on the very first attempt!
	// RetriesPerStep=2 MUST recover and still recognize it as a clean ISP (no false positive!).
	attempts := 0
	r4 := DiscoverThresholds(ctx, cfg, func(_ context.Context, _ string, _ int) bool {
		attempts++
		return attempts != 1 // First probe fails randomly, retry succeeds!
	})
	if !r4.RecommendKeepAlive {
		t.Fatalf("transient single drop caused false blackhole detection! %+v", r4)
	}
	t.Logf("[ISP 4 - Clean + 1 Drop] %s", r4.Summary())
}
