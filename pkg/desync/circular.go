package desync

import (
	"sync"
	"time"

	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

// CarrierKind enumerates available MIRAGE transport carriers.
type CarrierKind string

const (
	CarrierSub16KHTTP CarrierKind = "sub16k-http"
	CarrierTLSMimic   CarrierKind = "tls-mimic"
	CarrierUDPCPS     CarrierKind = "udp-cps"
	CarrierAsymSplit  CarrierKind = "split-asym"
)

// Strategy combines a carrier transport, a MorphPolicy, and TCP split offsets.
type Strategy struct {
	Name        string
	Carrier     CarrierKind
	Policy      shaper.MorphPolicy
	SplitPoints []int
}

// AutoCircular implements Zapret 2.0's `circular` / `zapret-auto.lua` adaptive strategy rotation
// directly inside the MIRAGE client, reacting to 16KB stalls, RST injections, and UDP blackholes
// WITHOUT dropping the user's logical SCL session.
type AutoCircular struct {
	mu          sync.Mutex
	strategies  []Strategy
	activeIdx   int
	failStreak  int
	rstCount    int
	udpDrops    int
	stallDetects int
	lastSwitch  time.Time
	onSwitch    func(oldStrat, newStrat Strategy, reason string)
}

func DefaultStrategies() []Strategy {
	return []Strategy{
		{
			Name:        "sub16k-balanced-split",
			Carrier:     CarrierSub16KHTTP,
			Policy:      shaper.DefaultAntiTSPU(),
			SplitPoints: []int{2, 18, 42},
		},
		{
			Name:        "sub10k-json-aggressive",
			Carrier:     CarrierSub16KHTTP,
			Policy:      shaper.AggressiveSub16KB(),
			SplitPoints: []int{1, 11, 29, 55},
		},
		{
			Name:        "tls-mimic-sub14k",
			Carrier:     CarrierTLSMimic,
			Policy:      shaper.HighThroughputTLS(),
			SplitPoints: []int{5, 24},
		},
		{
			Name:        "sub11k-low-entropy-ascii",
			Carrier:     CarrierSub16KHTTP,
			Policy:      shaper.LowEntropyStealth(),
			SplitPoints: []int{3, 15, 37},
		},
		{
			Name:        "udp-cps-awg2",
			Carrier:     CarrierUDPCPS,
			Policy:      shaper.DefaultAntiTSPU(),
			SplitPoints: nil,
		},
	}
}

func NewAutoCircular(strategies []Strategy, onSwitch func(oldStrat, newStrat Strategy, reason string)) *AutoCircular {
	if len(strategies) == 0 {
		strategies = DefaultStrategies()
	}
	return &AutoCircular{
		strategies: strategies,
		activeIdx:  0,
		onSwitch:   onSwitch,
	}
}

func (ac *AutoCircular) Current() Strategy {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	return ac.strategies[ac.activeIdx]
}

func (ac *AutoCircular) ReportSuccess() {
	ac.mu.Lock()
	ac.failStreak = 0
	ac.mu.Unlock()
}

// ReportStall reacts to silent blackhole drops (e.g., TSPU 16KB saturation drop).
func (ac *AutoCircular) ReportStall(bytesTransferred int) Strategy {
	ac.mu.Lock()
	defer ac.mu.Unlock()

	ac.stallDetects++
	old := ac.strategies[ac.activeIdx]

	// If stall happened near the 12KB-20KB window, tighten the per-carrier byte budget aggressively!
	if bytesTransferred >= 8000 && bytesTransferred <= 24000 {
		safeMax := bytesTransferred - 3500
		if safeMax < 6500 {
			safeMax = 6500
		}
		safeMin := safeMax - 2200
		if safeMin < 4500 {
			safeMin = 4500
		}
		for i := range ac.strategies {
			if ac.strategies[i].Policy.CarrierByteBudgetMax > safeMax {
				ac.strategies[i].Policy.CarrierByteBudgetMax = safeMax
				ac.strategies[i].Policy.CarrierByteBudgetMin = safeMin
			}
		}
	}

	ac.rotateLocked(old, "saturation-stall-detected")
	return ac.strategies[ac.activeIdx]
}

// ReportRST reacts to DPI TCP RST injection (e.g., high-entropy or signature trigger).
func (ac *AutoCircular) ReportRST() Strategy {
	ac.mu.Lock()
	defer ac.mu.Unlock()

	ac.rstCount++
	ac.failStreak++
	old := ac.strategies[ac.activeIdx]

	if ac.failStreak >= 2 {
		// Prefer a lower-entropy strategy on RST bursts.
		for offset := 1; offset <= len(ac.strategies); offset++ {
			idx := (ac.activeIdx + offset) % len(ac.strategies)
			if ac.strategies[idx].Policy.Entropy == entropy.ModeJSONMimic ||
				ac.strategies[idx].Policy.Entropy == entropy.ModeASCIIPrintable {
				ac.activeIdx = idx
				ac.failStreak = 0
				ac.lastSwitch = time.Now()
				if ac.onSwitch != nil {
					ac.onSwitch(old, ac.strategies[idx], "dpi-rst-low-entropy-fallback")
				}
				return ac.strategies[idx]
			}
		}
		ac.rotateLocked(old, "dpi-rst-burst")
	}
	return ac.strategies[ac.activeIdx]
}

// ReportUDPBlackhole immediately evacuates away from UDP-CPS to a TCP-based carrier.
func (ac *AutoCircular) ReportUDPBlackhole() Strategy {
	ac.mu.Lock()
	defer ac.mu.Unlock()

	ac.udpDrops++
	old := ac.strategies[ac.activeIdx]
	for offset := 1; offset <= len(ac.strategies); offset++ {
		idx := (ac.activeIdx + offset) % len(ac.strategies)
		if ac.strategies[idx].Carrier != CarrierUDPCPS {
			ac.activeIdx = idx
			ac.failStreak = 0
			ac.lastSwitch = time.Now()
			if ac.onSwitch != nil {
				ac.onSwitch(old, ac.strategies[idx], "udp-blackhole-tcp-evacuation")
			}
			return ac.strategies[idx]
		}
	}
	return ac.strategies[ac.activeIdx]
}

func (ac *AutoCircular) rotateLocked(old Strategy, reason string) {
	ac.activeIdx = (ac.activeIdx + 1) % len(ac.strategies)
	ac.failStreak = 0
	ac.lastSwitch = time.Now()
	if ac.onSwitch != nil {
		ac.onSwitch(old, ac.strategies[ac.activeIdx], reason)
	}
}
