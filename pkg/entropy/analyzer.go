package entropy

import (
	"bytes"
	"math"
)

// Stats describes the statistical fingerprint of a wire payload as observed by DPI.
type Stats struct {
	Length           int
	ShannonBits      float64 // bits per byte (0..8)
	PrintableRatio   float64 // fraction of printable ASCII (0x20..0x7E, \r, \n, \t)
	UniqueBytes      int
	HasKnownPrefix   bool
	TriggersEntropyDPI bool
}

// HasKnownProtocolPrefix checks for standard plaintext protocol headers (TLS, HTTP, SSH) exempted by DPI filters.
func HasKnownProtocolPrefix(data []byte) bool {
	if len(data) >= 3 && data[0] == 0x16 && data[1] == 0x03 && (data[2] >= 0x01 && data[2] <= 0x04) {
		return true // TLS Handshake
	}
	if len(data) >= 4 {
		prefixes := [][]byte{
			[]byte("GET "), []byte("POST"), []byte("PUT "), []byte("HEAD"),
			[]byte("HTTP"), []byte("SSH-"), []byte("CONN"),
		}
		for _, p := range prefixes {
			if bytes.HasPrefix(data, p) {
				return true
			}
		}
	}
	return false
}

// Analyze computes Shannon entropy and DPI high-entropy heuristic metrics (modeled after USENIX'23 GFW/TSPU filters).
func Analyze(data []byte) Stats {
	st := Stats{
		Length:         len(data),
		HasKnownPrefix: HasKnownProtocolPrefix(data),
	}
	if len(data) == 0 {
		return st
	}

	var freq [256]int
	printable := 0
	for _, b := range data {
		freq[b]++
		if (b >= 0x20 && b <= 0x7E) || b == '\r' || b == '\n' || b == '\t' {
			printable++
		}
	}

	total := float64(len(data))
	h := 0.0
	for _, cnt := range freq {
		if cnt == 0 {
			continue
		}
		st.UniqueBytes++
		p := float64(cnt) / total
		h -= p * math.Log2(p)
	}
	st.ShannonBits = h
	st.PrintableRatio = float64(printable) / total

	// Typical fully-encrypted traffic heuristic:
	// Non-exempt protocol prefix + sufficient sample length + high entropy or low printable ratio.
	if !st.HasKnownPrefix && len(data) >= 32 {
		if st.ShannonBits > 7.1 || (st.ShannonBits > 6.5 && st.PrintableRatio < 0.45) {
			st.TriggersEntropyDPI = true
		}
	}
	return st
}
