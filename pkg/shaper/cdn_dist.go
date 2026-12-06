package shaper

import (
	"math"
	"sync/atomic"
)

// CDNTrafficSampler generates realistic multimodal HTTPS/CDN connection byte budgets
// instead of a suspiciously narrow uniform [8KB..13KB] cutoff on every single socket!
//
// Distribution modeled on real web/CDN HTTPS connections:
//   -  5%: tiny telemetry / 304 / empty keepalive (500 .. 1,200 B)
//   - 35%: small API / favicon / font / JSON chunks (1,500 .. 4,800 B)
//   - 45%: medium JS / CSS / image chunks (5,000 .. 15,000 B)
//   - 15%: heavy asset / media chunks (18,000 .. 96,000 B)
//
// Every sampled budget is safely clamped below the ISP's measured blackhole ceiling (SafeCeiling),
// so when an ISP has a 16KB or 28KB limit, no socket crosses it, yet the size histogram stays natural!
type CDNTrafficSampler struct {
	SafeCeiling int // 0 = unclamped (clean ISP); >0 = dynamically discovered 0.80 * threshold
}

func NewCDNTrafficSampler(safeCeiling int) *CDNTrafficSampler {
	return &CDNTrafficSampler{SafeCeiling: safeCeiling}
}

// SampleBudget returns the next connection byte budget drawn from the multimodal CDN distribution.
func (s *CDNTrafficSampler) SampleBudget() int {
	u := randFloat01()
	var size int
	switch {
	case u < 0.05:
		// Tiny telemetry / empty response
		size = randIntRange(500, 1200)
	case u < 0.40:
		// Small API / CSS / favicon
		size = randIntRange(1500, 4800)
	case u < 0.85:
		// Medium log-normal-like JS / JSON / thumbnail
		// Transform uniform into right-skewed [4800..15000]
		skew := math.Pow(randFloat01(), 1.6)
		size = 4800 + int(skew*10200)
	default:
		// Heavy media / bundle chunk
		skew := math.Pow(randFloat01(), 1.8)
		size = 18000 + int(skew*78000)
	}

	if s.SafeCeiling > 0 && size > s.SafeCeiling {
		// Clamp into [0.65*SafeCeiling .. SafeCeiling] so capped heavy flows still vary naturally.
		floorCap := int(float64(s.SafeCeiling) * 0.65)
		if floorCap < 1500 {
			floorCap = 1500
		}
		size = randIntRange(floorCap, s.SafeCeiling)
	}
	return size
}

// DomainSharder distributes connections across multiple hostnames (e.g. api., cdn1., static., img.),
// matching real browser domain-sharding behavior and lowering per-SNI connection concentration.
type DomainSharder struct {
	hosts []string
	idx   atomic.Uint64
}

func NewDomainSharder(hosts []string, fallback string) *DomainSharder {
	clean := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h != "" {
			clean = append(clean, h)
		}
	}
	if len(clean) == 0 {
		if fallback == "" {
			fallback = "cdn.edge-metrics.net"
		}
		clean = []string{fallback}
	}
	return &DomainSharder{hosts: clean}
}

// Pick returns the next sharded hostname using randomized weighted selection.
func (d *DomainSharder) Pick() string {
	if len(d.hosts) == 1 {
		return d.hosts[0]
	}
	i := randIntRange(0, len(d.hosts)-1)
	d.idx.Add(1)
	return d.hosts[i]
}
