package telemetry

import (
	"encoding/json"
	"math"
	"sync"
	"time"
)

// ASNReport is a strictly anonymous strategy outcome report sent by clients via FrameASNReport.
// Privacy guarantee: contains ONLY provider ASN + strategy metrics — NEVER client IP, UserID, or browsing history!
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

type stratStats struct {
	CarrierMode  string
	EWMAWinRate  float64
	EWMARTTMs    float64
	EWMAUpLimit  float64
	EWMADownLim  float64
	Samples      int
	LastUpdated  time.Time
}

// Recommendation is the collective best strategy computed for a provider ASN ("Collective blockcheck2").
type Recommendation struct {
	ASN                 uint32  `json:"asn"`
	StrategyName        string  `json:"strategy_name"`
	CarrierMode         string  `json:"carrier_mode"`
	EstimatedDownLimit  int     `json:"estimated_down_limit"`
	EstimatedUpLimit    int     `json:"estimated_up_limit"`
	ConfidenceScore     float64 `json:"confidence_score"`
	SampleCount         int     `json:"sample_count"`
}

// ASNOracle aggregates anonymous per-ASN telemetry across clients so that once ONE user on an ISP
// discovers a working strategy and threshold, all other users on that ASN immediately receive it
// via FrameMorphUpdate without running manual blockcheck2.
type ASNOracle struct {
	mu    sync.RWMutex
	byASN map[uint32]map[string]*stratStats // asn -> strategyName -> stats
	alpha float64                           // EWMA smoothing factor (0.25 adapts quickly to new ISP blocks)
}

func NewASNOracle() *ASNOracle {
	return &ASNOracle{
		byASN: make(map[uint32]map[string]*stratStats),
		alpha: 0.25,
	}
}

// Ingest updates aggregate EWMA statistics for (report.ASN, report.StrategyName).
func (o *ASNOracle) Ingest(rep ASNReport) {
	if rep.ASN == 0 || rep.StrategyName == "" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	perASN, ok := o.byASN[rep.ASN]
	if !ok {
		perASN = make(map[string]*stratStats)
		o.byASN[rep.ASN] = perASN
	}
	st, exists := perASN[rep.StrategyName]
	win := 0.0
	if rep.Success {
		win = 1.0
	}
	if !exists {
		perASN[rep.StrategyName] = &stratStats{
			CarrierMode: rep.CarrierMode,
			EWMAWinRate: win,
			EWMARTTMs:   float64(rep.RTTMs),
			EWMADownLim: float64(rep.MeasuredDownLimit),
			EWMAUpLimit: float64(rep.MeasuredUpLimit),
			Samples:     1,
			LastUpdated: time.Now(),
		}
		return
	}

	a := o.alpha
	st.EWMAWinRate = a*win + (1-a)*st.EWMAWinRate
	if rep.RTTMs > 0 {
		st.EWMARTTMs = a*float64(rep.RTTMs) + (1-a)*st.EWMARTTMs
	}
	if rep.MeasuredDownLimit > 0 {
		if st.EWMADownLim == 0 {
			st.EWMADownLim = float64(rep.MeasuredDownLimit)
		} else {
			st.EWMADownLim = a*float64(rep.MeasuredDownLimit) + (1-a)*st.EWMADownLim
		}
	}
	if rep.MeasuredUpLimit > 0 {
		if st.EWMAUpLimit == 0 {
			st.EWMAUpLimit = float64(rep.MeasuredUpLimit)
		} else {
			st.EWMAUpLimit = a*float64(rep.MeasuredUpLimit) + (1-a)*st.EWMAUpLimit
		}
	}
	if rep.CarrierMode != "" {
		st.CarrierMode = rep.CarrierMode
	}
	st.Samples++
	st.LastUpdated = time.Now()
}

// Recommend returns the highest-scoring working strategy for the given provider ASN.
func (o *ASNOracle) Recommend(asn uint32) (Recommendation, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()

	perASN, ok := o.byASN[asn]
	if !ok || len(perASN) == 0 {
		return Recommendation{}, false
	}

	var best Recommendation
	bestScore := -1.0
	for name, st := range perASN {
		// Score balances high recent win rate, sample confidence, and low latency penalty.
		confidence := 1.0 - math.Exp(-float64(st.Samples)/3.0)
		rttPenalty := math.Min(st.EWMARTTMs/1000.0, 0.25)
		score := st.EWMAWinRate*(0.7+0.3*confidence) - 0.15*rttPenalty
		if score > bestScore {
			bestScore = score
			best = Recommendation{
				ASN:                asn,
				StrategyName:       name,
				CarrierMode:        st.CarrierMode,
				EstimatedDownLimit: int(math.Round(st.EWMADownLim)),
				EstimatedUpLimit:   int(math.Round(st.EWMAUpLimit)),
				ConfidenceScore:    st.EWMAWinRate,
				SampleCount:        st.Samples,
			}
		}
	}
	return best, bestScore >= 0
}
