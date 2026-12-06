package telemetry

import "testing"

func TestASNOracleCollectiveStrategySelectionAndAdaptation(t *testing.T) {
	oracle := NewASNOracle()
	const asnMTS uint32 = 8359

	// Initial clients report udp-cps failing on MTS, while h2-sub16k succeeds with measured 16KB limit.
	for i := 0; i < 4; i++ {
		oracle.Ingest(ASNReport{ASN: asnMTS, StrategyName: "udp-cps", CarrierMode: "udp-cps", Success: false, RTTMs: 900})
		oracle.Ingest(ASNReport{ASN: asnMTS, StrategyName: "h2-sub16k", CarrierMode: "h2-utls", MeasuredDownLimit: 16384, Success: true, RTTMs: 62})
	}

	rec, ok := oracle.Recommend(asnMTS)
	if !ok || rec.StrategyName != "h2-sub16k" || rec.EstimatedDownLimit != 16384 {
		t.Fatalf("expected h2-sub16k recommendation for AS%d, got %+v (ok=%v)", asnMTS, rec, ok)
	}
	t.Logf("AS%d initial collective recommendation: %+v", asnMTS, rec)

	// Simulate ISP suddenly blocking h2-sub16k while split-asym-multipath starts winning!
	for i := 0; i < 8; i++ {
		oracle.Ingest(ASNReport{ASN: asnMTS, StrategyName: "h2-sub16k", CarrierMode: "h2-utls", Success: false, RTTMs: 1200})
		oracle.Ingest(ASNReport{ASN: asnMTS, StrategyName: "multipath-asym", CarrierMode: "multipath", MeasuredDownLimit: 12000, Success: true, RTTMs: 75})
	}

	rec2, ok := oracle.Recommend(asnMTS)
	if !ok || rec2.StrategyName != "multipath-asym" {
		t.Fatalf("expected EWMA adaptation to multipath-asym after ISP block, got %+v", rec2)
	}
	t.Logf("AS%d adapted collective recommendation after block: %+v", asnMTS, rec2)
}
