package routing

import "encoding/binary"

const dnsTypeAAAA = 28

// SynthesizeEmptyAAAA inspects a raw DNS query (RFC 1035 wire format). If it is a single
// AAAA question it returns a NOERROR response with zero answers (NODATA), so applications fall
// back to IPv4 instead of trying IPv6 paths that a VPN tunnel without IPv6 egress would drop
// (or that would leak around the tunnel). Returns ok=false for anything else.
func SynthesizeEmptyAAAA(query []byte) (resp []byte, ok bool) {
	if len(query) < 12+5 {
		return nil, false
	}
	flags := binary.BigEndian.Uint16(query[2:4])
	if flags&0x8000 != 0 { // QR=1: already a response
		return nil, false
	}
	if opcode := (flags >> 11) & 0xF; opcode != 0 { // standard QUERY only
		return nil, false
	}
	if binary.BigEndian.Uint16(query[4:6]) != 1 { // exactly one question
		return nil, false
	}
	off := 12
	for {
		if off >= len(query) {
			return nil, false
		}
		l := int(query[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 != 0 { // compression pointers are not valid in a query QNAME
			return nil, false
		}
		off += 1 + l
		if off > 12+255 {
			return nil, false
		}
	}
	if off+4 > len(query) {
		return nil, false
	}
	if binary.BigEndian.Uint16(query[off:off+2]) != dnsTypeAAAA {
		return nil, false
	}
	qEnd := off + 4

	resp = make([]byte, qEnd)
	copy(resp, query[:qEnd])
	rd := flags & 0x0100
	binary.BigEndian.PutUint16(resp[2:4], 0x8000|rd|0x0080) // QR=1, RD copied, RA=1, RCODE=NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 0)                // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:10], 0)               // NSCOUNT
	binary.BigEndian.PutUint16(resp[10:12], 0)              // ARCOUNT (EDNS OPT dropped)
	return resp, true
}
