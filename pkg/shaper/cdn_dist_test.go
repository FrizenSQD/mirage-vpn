package shaper

import "testing"

func TestCDNTrafficSamplerRealisticVarianceAndCeilingClamp(t *testing.T) {
	// 1. Clamped under a discovered 12,800B ISP ceiling: MUST exhibit diverse small/medium/near-cap sizes, NEVER uniform 8-13KB!
	capped := NewCDNTrafficSampler(12800)
	var tiny, small, medium int
	for i := 0; i < 2000; i++ {
		b := capped.SampleBudget()
		if b > 12800 {
			t.Fatalf("budget %d exceeded SafeCeiling 12800", b)
		}
		switch {
		case b < 1500:
			tiny++
		case b < 5000:
			small++
		default:
			medium++
		}
	}
	if tiny == 0 || small < 500 || medium < 800 {
		t.Fatalf("distribution too narrow (would fingerprint): tiny=%d small=%d medium=%d", tiny, small, medium)
	}
	t.Logf("Capped(12800B) CDN distribution over 2000 conns: tiny(<1.5K)=%d small(1.5-5K)=%d medium(5-12.8K)=%d", tiny, small, medium)

	// 2. Unclamped (clean ISP): MUST produce heavy >20KB connections too!
	clean := NewCDNTrafficSampler(0)
	heavy := 0
	for i := 0; i < 1000; i++ {
		if clean.SampleBudget() > 20000 {
			heavy++
		}
	}
	if heavy < 80 {
		t.Fatalf("expected realistic heavy >20KB tail on clean ISP, got %d/1000", heavy)
	}

	// 3. DomainSharder spreads across all configured domains.
	ds := NewDomainSharder([]string{"api.example.com", "cdn1.example.com", "static.example.com"}, "")
	seen := map[string]int{}
	for i := 0; i < 100; i++ {
		seen[ds.Pick()]++
	}
	if len(seen) != 3 {
		t.Fatalf("expected domain sharding across 3 hosts, got %v", seen)
	}
}
