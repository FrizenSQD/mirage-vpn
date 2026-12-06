package telemetry

import "testing"

func TestASNOracleAntiPoisoningAndQuorumRecommendation(t *testing.T) {
	oracle := NewASNOracle(2) // Require >=2 distinct authenticated reporters!
	const asnMTS uint32 = 8359

	// Single malicious user floods 100 bogus reports trying to promote a broken strategy!
	for i := 0; i < 100; i++ {
		oracle.Ingest("attacker-uid-1", ASNReport{
			ASN: asnMTS, StrategyName: "broken-poison-strat", CarrierMode: "udp-cps", Success: true, RTTMs: 10,
		})
	}
	// Quorum=2 MUST block the lone attacker completely!
	if rec, ok := oracle.Recommend(asnMTS); ok {
		t.Fatalf("ANTI-POISONING FAILURE: lone attacker passed quorum: %+v", rec)
	}

	// Two honest distinct users report working strategy with measured 24KB limit.
	oracle.Ingest("user-alice", ASNReport{
		ASN: asnMTS, StrategyName: "sub24k-h2", CarrierMode: "h2", MeasuredDownLimit: 24576, Success: true, RTTMs: 55,
	})
	oracle.Ingest("user-bob", ASNReport{
		ASN: asnMTS, StrategyName: "sub24k-h2", CarrierMode: "h2", MeasuredDownLimit: 24576, Success: true, RTTMs: 65,
	})
	// Attacker tries to downvote sub24k-h2 50 times -> counts as ONLY 1 vote out of 3 (win rate stays 66.7%)!
	for i := 0; i < 50; i++ {
		oracle.Ingest("attacker-uid-1", ASNReport{
			ASN: asnMTS, StrategyName: "sub24k-h2", CarrierMode: "h2", Success: false, RTTMs: 900,
		})
	}

	rec, ok := oracle.Recommend(asnMTS)
	if !ok || rec.StrategyName != "sub24k-h2" || rec.DistinctReporters != 3 || rec.WinRate < 0.65 {
		t.Fatalf("expected honest quorum sub24k-h2 to survive 50x flood from 1 attacker, got %+v (ok=%v)", rec, ok)
	}
	t.Logf("ASNOracle anti-poisoning verified: attacker 100x flood blocked; honest quorum won (winRate=%.2f, reporters=%d, estDown=%dB)",
		rec.WinRate, rec.DistinctReporters, rec.EstimatedDownLimit)
}
