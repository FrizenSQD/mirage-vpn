package shaper

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"

	"github.com/mirage-vpn/mirage/pkg/entropy"
)

// MorphPolicy defines the dynamically updatable anti-DPI shaping profile
// (synthesizing AnyTLS cmdUpdatePaddingScheme + Sub-16KB STSS budgets + Sudoku entropy control).
type MorphPolicy struct {
	PolicyID uint32       `json:"policy_id"`
	Name     string       `json:"name"`
	Entropy  entropy.Mode `json:"entropy_mode"`

	// Sub-Threshold Ephemeral Carrier budget (kept strictly below the 16,384B TSPU saturation point).
	CarrierByteBudgetMin int `json:"carrier_byte_budget_min"`
	CarrierByteBudgetMax int `json:"carrier_byte_budget_max"`
	CarrierMaxLifetimeMs int `json:"carrier_max_lifetime_ms"`

	// AnyTLS-inspired early packet shaping (defeats TLS-in-TLS size fingerprinting).
	EarlyPacketCount int     `json:"early_packet_count"`
	EarlySplitMin    int     `json:"early_split_min"`
	EarlySplitMax    int     `json:"early_split_max"`
	ChaffProbability float64 `json:"chaff_probability"`
	ChaffMinBytes    int     `json:"chaff_min_bytes"`
	ChaffMaxBytes    int     `json:"chaff_max_bytes"`

	// Micro-jitter in milliseconds for early packets to blur IAT correlation.
	JitterMinMs int `json:"jitter_min_ms"`
	JitterMaxMs int `json:"jitter_max_ms"`

	// Application-level first record splitting (cooperative with Zapret 2.0).
	SplitFirstRecord bool `json:"split_first_record"`
}

func DefaultAntiTSPU() MorphPolicy {
	return MorphPolicy{
		PolicyID:             1,
		Name:                 "anti-tspu-sub16k",
		Entropy:              entropy.ModeBalanced,
		CarrierByteBudgetMin: 8500,
		CarrierByteBudgetMax: 12800,
		CarrierMaxLifetimeMs: 25000,
		EarlyPacketCount:     8,
		EarlySplitMin:        180,
		EarlySplitMax:        440,
		ChaffProbability:     0.30,
		ChaffMinBytes:        32,
		ChaffMaxBytes:        280,
		JitterMinMs:          1,
		JitterMaxMs:          6,
		SplitFirstRecord:     true,
	}
}

func AggressiveSub16KB() MorphPolicy {
	return MorphPolicy{
		PolicyID:             2,
		Name:                 "aggressive-sub10k-json",
		Entropy:              entropy.ModeJSONMimic,
		CarrierByteBudgetMin: 6000,
		CarrierByteBudgetMax: 9800,
		CarrierMaxLifetimeMs: 15000,
		EarlyPacketCount:     10,
		EarlySplitMin:        120,
		EarlySplitMax:        320,
		ChaffProbability:     0.45,
		ChaffMinBytes:        48,
		ChaffMaxBytes:        360,
		JitterMinMs:          2,
		JitterMaxMs:          10,
		SplitFirstRecord:     true,
	}
}

func LowEntropyStealth() MorphPolicy {
	return MorphPolicy{
		PolicyID:             3,
		Name:                 "low-entropy-ascii",
		Entropy:              entropy.ModeASCIIPrintable,
		CarrierByteBudgetMin: 7500,
		CarrierByteBudgetMax: 11500,
		CarrierMaxLifetimeMs: 20000,
		EarlyPacketCount:     8,
		EarlySplitMin:        160,
		EarlySplitMax:        380,
		ChaffProbability:     0.35,
		ChaffMinBytes:        40,
		ChaffMaxBytes:        240,
		JitterMinMs:          1,
		JitterMaxMs:          8,
		SplitFirstRecord:     true,
	}
}

func HighThroughputTLS() MorphPolicy {
	return MorphPolicy{
		PolicyID:             4,
		Name:                 "high-throughput-tls",
		Entropy:              entropy.ModeRaw,
		CarrierByteBudgetMin: 11000,
		CarrierByteBudgetMax: 14200,
		CarrierMaxLifetimeMs: 40000,
		EarlyPacketCount:     6,
		EarlySplitMin:        240,
		EarlySplitMax:        640,
		ChaffProbability:     0.15,
		ChaffMinBytes:        16,
		ChaffMaxBytes:        160,
		JitterMinMs:          0,
		JitterMaxMs:          3,
		SplitFirstRecord:     true,
	}
}

func (p MorphPolicy) Marshal() ([]byte, error) {
	return json.Marshal(p)
}

func UnmarshalPolicy(data []byte) (MorphPolicy, error) {
	var p MorphPolicy
	err := json.Unmarshal(data, &p)
	return p, err
}

func randIntRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	span := uint32(maxVal - minVal + 1)
	return minVal + int(binary.BigEndian.Uint32(b[:])%span)
}

func randFloat01() float64 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return float64(binary.BigEndian.Uint32(b[:])) / float64(^uint32(0))
}

// NextCarrierBudget picks a randomized per-socket byte ceiling strictly below the 16KB threshold.
func (p MorphPolicy) NextCarrierBudget() int {
	b := randIntRange(p.CarrierByteBudgetMin, p.CarrierByteBudgetMax)
	if b <= 1024 {
		return 8500
	}
	return b
}
