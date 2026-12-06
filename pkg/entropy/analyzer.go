package entropy

import (
	"bytes"
	"math"
)

// Stats describes the statistical fingerprint of a wire payload or full stream as observed by DPI.
type Stats struct {
	Length             int
	ShannonBits        float64 // bits per byte (0..8) over the ENTIRE buffer
	MaxWindowShannon   float64 // worst-case Shannon entropy across any 256-byte sliding window
	PrintableRatio     float64 // fraction of printable ASCII (0x20..0x7E, \r, \n, \t)
	UniqueBytes        int
	HasKnownPrefix     bool
	TriggersEntropyDPI bool
}

// HasKnownProtocolPrefix checks for standard plaintext protocol headers (TLS, HTTP, SSH).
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

func shannonOf(data []byte) (h float64, printable float64, unique int) {
	if len(data) == 0 {
		return 0, 0, 0
	}
	var freq [256]int
	pCnt := 0
	for _, b := range data {
		freq[b]++
		if (b >= 0x20 && b <= 0x7E) || b == '\r' || b == '\n' || b == '\t' {
			pCnt++
		}
	}
	total := float64(len(data))
	for _, cnt := range freq {
		if cnt == 0 {
			continue
		}
		unique++
		p := float64(cnt) / total
		h -= p * math.Log2(p)
	}
	return h, float64(pCnt) / total, unique
}

// Analyze inspects the ENTIRE buffer (not just a small prefix!) and computes both global
// and worst-case 256-byte window Shannon entropy plus printable ASCII ratio.
func Analyze(data []byte) Stats {
	st := Stats{
		Length:         len(data),
		HasKnownPrefix: HasKnownProtocolPrefix(data),
	}
	if len(data) == 0 {
		return st
	}

	st.ShannonBits, st.PrintableRatio, st.UniqueBytes = shannonOf(data)
	st.MaxWindowShannon = st.ShannonBits

	// Sliding 256-byte window inspection across the entire payload so high-entropy blobs
	// hidden behind a benign prefix (like an HTTP header) are still caught!
	const winSize = 256
	if len(data) > winSize {
		for off := 0; off+winSize <= len(data); off += 64 {
			wh, _, _ := shannonOf(data[off : off+winSize])
			if wh > st.MaxWindowShannon {
				st.MaxWindowShannon = wh
			}
		}
	}

	// Strict heuristic: catches BOTH raw high-entropy streams AND high-entropy binary bodies hidden after text headers!
	if len(data) >= 32 {
		if !st.HasKnownPrefix && (st.ShannonBits > 7.1 || (st.ShannonBits > 6.5 && st.PrintableRatio < 0.45)) {
			st.TriggersEntropyDPI = true
		}
		// Even WITH an HTTP prefix, flag if any 256B body window has raw random binary entropy (>7.25 b/B).
		if st.MaxWindowShannon > 7.25 && st.PrintableRatio < 0.70 {
			st.TriggersEntropyDPI = true
		}
	}
	return st
}
