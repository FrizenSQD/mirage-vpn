package telemetry

import (
	"encoding/json"
	"math"
	"sync"
	"time"
)

// ASNReport carries provider ASN strategy metrics sent by clients via FrameASNReport.
// Privacy note: the server inherently observes the client's transport IP on connect,
// but ASNOracle stores ONLY per-ASN aggregate votes keyed by an opaque reporter ID (never IPs or browsing history).
type ASNReport struct {
	ASN               uint32 `json:"asn"`
	StrategyName      string `json:"strategy_name"`
	CarrierMode       string `json:"carrier_mode"`
	MeasuredDownLimit int    `json:"measured_down_limit"` // 0 = unlimited
	MeasuredUpLimit   int    `json:"measured_up_limit"`   // 0 = unlimited
	Success           bool   `json:"success"`
	RTTMs             int    `json:"rtt_ms"`
}

func (r ASNReport) Marshal() ([]byte, error) {
	return json.Marshal(r)
}

func UnmarshalASNReport(data []byte) (ASNReport, error) {
	var r ASNReport
	err := json.Unmarshal(data, &r)
	return r, err
}

type voterRecord struct {
	report    ASNReport
	updatedAt time.Time
}

// Recommendation is the quorum-validated collective strategy for a provider ASN.
type Recommendation struct {
	ASN                uint32  `json:"asn"`
	StrategyName       string  `json:"strategy_name"`
	CarrierMode        string  `json:"carrier_mode"`
	EstimatedDownLimit int     `json:"estimated_down_limit"`
	EstimatedUpLimit   int     `json:"estimated_up_limit"`
	WinRate            float64 `json:"win_rate"`
	DistinctReporters  int     `json:"distinct_reporters"`
}

// ASNOracle aggregates per-ASN strategy outcomes with anti-poisoning protection:
//   - Strict 1-vote-per-reporter cap per (ASN, strategy) within VoteTTL (a single malicious user flooding
//     100 bogus reports merely overwrites their own single vote and cannot outvote honest users!).
//   - Quorum requirement (MinDistinctReporters, default 2) before publishing a recommendation to new clients.
type ASNOracle struct {
	mu                   sync.RWMutex
	byASN                map[uint32]map[string]map[string]voterRecord // asn -> strategy -> reporterID -> latest vote
	MinDistinctReporters int
	VoteTTL              time.Duration
}

func NewASNOracle(minDistinctReporters int) *ASNOracle {
	if minDistinctReporters <= 0 {
		minDistinctReporters = 2
	}
	return &ASNOracle{
		byASN:                make(map[uint32]map[string]map[string]voterRecord),
		MinDistinctReporters: minDistinctReporters,
		VoteTTL:              30 * time.Minute,
	}
}

// Ingest records or updates the single active vote for (reporterID, report.ASN, report.StrategyName).
// reporterID MUST be assigned server-side (e.g. authenticated UserID or SessionID), never trusted from client payload.
func (o *ASNOracle) Ingest(reporterID string, rep ASNReport) {
	if rep.ASN == 0 || rep.StrategyName == "" || reporterID == "" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	perASN, ok := o.byASN[rep.ASN]
	if !ok {
		perASN = make(map[string]map[string]voterRecord)
		o.byASN[rep.ASN] = perASN
	}
	voters, ok := perASN[rep.StrategyName]
	if !ok {
		voters = make(map[string]voterRecord)
		perASN[rep.StrategyName] = voters
	}
	// Anti-poisoning: overwrite this reporter's single vote instead of accumulating unbounded weight!
	voters[reporterID] = voterRecord{
		report:    rep,
		updatedAt: time.Now(),
	}
}

// Recommend returns the highest-scoring strategy for asn that satisfies MinDistinctReporters quorum.
func (o *ASNOracle) Recommend(asn uint32) (Recommendation, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()

	perASN, ok := o.byASN[asn]
	if !ok || len(perASN) == 0 {
		return Recommendation{}, false
	}

	now := time.Now()
	var best Recommendation
	bestScore := -1.0

	for name, voters := range perASN {
		var wins, count int
		var sumRTT, sumDown, sumUp, cntDown, cntUp float64
		var mode string
		for _, v := range voters {
			if now.Sub(v.updatedAt) > o.VoteTTL {
				continue
			}
			count++
			if v.report.Success {
				wins++
			}
			if v.report.RTTMs > 0 {
				sumRTT += float64(v.report.RTTMs)
			}
			if v.report.MeasuredDownLimit > 0 {
				sumDown += float64(v.report.MeasuredDownLimit)
				cntDown++
			}
			if v.report.MeasuredUpLimit > 0 {
				sumUp += float64(v.report.MeasuredUpLimit)
				cntUp++
			}
			if v.report.CarrierMode != "" {
				mode = v.report.CarrierMode
			}
		}
		if count < o.MinDistinctReporters {
			continue
		}
		winRate := float64(wins) / float64(count)
		avgRTT := sumRTT / float64(count)
		rttPenalty := math.Min(avgRTT/1000.0, 0.25)
		score := winRate - 0.15*rttPenalty

		if score > bestScore {
			bestScore = score
			estDown := 0
			if cntDown > 0 {
				estDown = int(math.Round(sumDown / cntDown))
			}
			estUp := 0
			if cntUp > 0 {
				estUp = int(math.Round(sumUp / cntUp))
			}
			best = Recommendation{
				ASN:                asn,
				StrategyName:       name,
				CarrierMode:        mode,
				EstimatedDownLimit: estDown,
				EstimatedUpLimit:   estUp,
				WinRate:            winRate,
				DistinctReporters:  count,
			}
		}
	}
	return best, bestScore >= 0
}
