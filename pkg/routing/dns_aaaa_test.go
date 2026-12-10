package routing

import (
	"encoding/binary"
	"testing"
)

func buildQuery(id uint16, name string, qtype uint16, withEDNS bool) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], id)
	binary.BigEndian.PutUint16(q[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(q[4:6], 1)
	if withEDNS {
		binary.BigEndian.PutUint16(q[10:12], 1)
	}
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			q = append(q, byte(i-start))
			q = append(q, name[start:i]...)
			start = i + 1
		}
	}
	q = append(q, 0, byte(qtype>>8), byte(qtype), 0, 1)
	if withEDNS {
		q = append(q, 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0)
	}
	return q
}

func TestSynthesizeEmptyAAAABlocksIPv6Resolution(t *testing.T) {
	q := buildQuery(0xBEEF, "www.example.com", 28, true)
	resp, ok := SynthesizeEmptyAAAA(q)
	if !ok {
		t.Fatal("AAAA query must be answered locally")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0xBEEF {
		t.Fatal("transaction ID must be preserved")
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 || flags&0x000F != 0 || flags&0x0100 == 0 {
		t.Fatalf("bad flags %#04x (need QR=1, RD copied, NOERROR)", flags)
	}
	if binary.BigEndian.Uint16(resp[4:6]) != 1 || binary.BigEndian.Uint16(resp[6:8]) != 0 || binary.BigEndian.Uint16(resp[10:12]) != 0 {
		t.Fatal("NODATA response must echo 1 question, 0 answers, 0 additional")
	}
	if len(resp) != len(q)-11 {
		t.Fatalf("EDNS OPT record must be stripped: len=%d", len(resp))
	}

	if _, ok := SynthesizeEmptyAAAA(buildQuery(1, "www.example.com", 1, false)); ok {
		t.Fatal("A queries must go through the tunnel")
	}
	if _, ok := SynthesizeEmptyAAAA(resp); ok {
		t.Fatal("responses must not be treated as queries")
	}
	if _, ok := SynthesizeEmptyAAAA([]byte{1, 2, 3}); ok {
		t.Fatal("garbage must be rejected")
	}
}

func FuzzSynthesizeEmptyAAAA(f *testing.F) {
	f.Add(buildQuery(1, "a.b", 28, false))
	f.Add(buildQuery(2, "example.org", 1, true))
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 28, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		resp, ok := SynthesizeEmptyAAAA(data)
		if ok && (len(resp) < 12 || len(resp) > len(data)) {
			t.Fatalf("invalid synthesized response length %d for input %d", len(resp), len(data))
		}
	})
}
