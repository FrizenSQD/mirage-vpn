package desync

import (
	"testing"

	"github.com/mirage-vpn/mirage/pkg/entropy"
)

func TestAutoCircularReactsTo16KBStallRSTAndUDPBlackhole(t *testing.T) {
	var reasons []string
	ac := NewAutoCircular(DefaultStrategies(), func(oldS, newS Strategy, reason string) {
		reasons = append(reasons, reason)
		t.Logf("AutoCircular switch: %s -> %s (%s) budget=[%d..%d] entropy=%s",
			oldS.Name, newS.Name, reason, newS.Policy.CarrierByteBudgetMin, newS.Policy.CarrierByteBudgetMax, newS.Policy.Entropy)
	})

	// 1. Simulate 16KB saturation stall.
	afterStall := ac.ReportStall(16384)
	if afterStall.Policy.CarrierByteBudgetMax >= 16384 {
		t.Fatalf("expected tightened budget below 16KB, got %d", afterStall.Policy.CarrierByteBudgetMax)
	}

	// 2. Simulate RST burst -> must switch to low-entropy mode (json-mimic or ascii-printable).
	ac.ReportRST()
	afterRST := ac.ReportRST()
	if afterRST.Policy.Entropy != entropy.ModeJSONMimic && afterRST.Policy.Entropy != entropy.ModeASCIIPrintable {
		t.Fatalf("expected low-entropy fallback on RST burst, got %s", afterRST.Policy.Entropy)
	}

	// 3. Simulate UDP blackhole -> must evacuate to TCP carrier.
	udpFirst := NewAutoCircular([]Strategy{
		{Name: "udp-only", Carrier: CarrierUDPCPS, Policy: DefaultStrategies()[0].Policy},
		DefaultStrategies()[0],
	}, nil)
	evacuated := udpFirst.ReportUDPBlackhole()
	if evacuated.Carrier == CarrierUDPCPS {
		t.Fatal("expected UDP blackhole evacuation to non-UDP carrier")
	}
	if len(reasons) < 2 {
		t.Fatalf("expected at least 2 recorded transitions, got %d", len(reasons))
	}
}
