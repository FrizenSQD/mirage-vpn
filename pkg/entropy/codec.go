package entropy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Mode controls the Shannon entropy and byte layout of encoded MIRAGE wire payloads.
type Mode uint8

const (
	// ModeRaw transmits raw AEAD ciphertext (zero overhead; intended inside valid uTLS 1.3).
	ModeRaw Mode = 0
	// ModeASCIIPrintable maps IV-randomized ciphertext to a keyed 16-char printable ASCII alphabet with delimiters.
	// Shannon entropy: ~4.3 bits/byte, 100% printable ASCII, IND-CPA randomized per call.
	ModeASCIIPrintable Mode = 1
	// ModeJSONMimic wraps IV-randomized keyed ASCII ciphertext in varied realistic JSON telemetry envelopes.
	// Shannon entropy: ~5.5 - 6.0 bits/byte, 100% printable ASCII, randomized schema fields.
	ModeJSONMimic Mode = 2
	// ModeBalanced maps IV-randomized ciphertext via 3->4 keyed URL-safe printable ASCII (+33% overhead).
	// Shannon entropy: ~5.9 - 6.0 bits/byte, 100% printable ASCII, zero cross-request prefix correlation.
	ModeBalanced Mode = 3

	codecIVSize = 8
)

func (m Mode) String() string {
	switch m {
	case ModeRaw:
		return "raw"
	case ModeASCIIPrintable:
		return "ascii-printable"
	case ModeJSONMimic:
		return "json-mimic"
	case ModeBalanced:
		return "balanced"
	default:
		return "unknown"
	}
}

func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "raw":
		return ModeRaw, nil
	case "ascii", "ascii-printable":
		return ModeASCIIPrintable, nil
	case "json", "json-mimic":
		return ModeJSONMimic, nil
	case "balanced", "b64":
		return ModeBalanced, nil
	default:
		return ModeRaw, fmt.Errorf("mirage/entropy: unknown mode %q", s)
	}
}

var (
	ErrDecodeFailed = errors.New("mirage/entropy: corrupted or mismatched keyed encoding")
	base16Pool      = []byte("etaoinshrdlucmfw")
	base64Pool      = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
	sepPool         = []byte(" -_.")

	jsonEvents  = []string{"perf_sample", "web_vitals", "route_timing", "asset_metrics", "edge_trace", "render_batch"}
	jsonRegions = []string{"eu-central", "eu-west", "us-east", "ap-south", "eu-north"}
	jsonSDKs    = []string{"web-2.4.1", "js-3.1.0", "rum-1.9.4", "beacon-4.0"}
)

// Codec performs randomized, key-dependent bijective entropy shaping.
// Unlike static deterministic substitution (v1), every Encode call generates a fresh 8-byte CSPRNG IV
// and masks the payload with SHAKE256(K_entropy || IV) before symbol mapping, guaranteeing IND-CPA
// unlinkability across requests of the same session (zero shared prefix even for identical inputs!).
type Codec struct {
	key       []byte
	enc16     [16]byte
	dec16     [256]int8
	enc64     [64]byte
	dec64     [256]int8
	sepStride int
	sepOffset int
}

func keyedShuffle(key []byte, domain string, src []byte) []byte {
	out := append([]byte(nil), src...)
	shake := sha3.NewSHAKE256()
	shake.Write([]byte("mirage-v2-entropy|"))
	shake.Write([]byte(domain))
	shake.Write(key)

	var rb [8]byte
	for i := len(out) - 1; i > 0; i-- {
		_, _ = shake.Read(rb[:])
		j := int(binary.BigEndian.Uint64(rb[:]) % uint64(i+1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// NewCodec derives key-dependent encoding tables from K_entropy.
func NewCodec(entropyKey []byte) *Codec {
	if len(entropyKey) == 0 {
		entropyKey = []byte("mirage-default-entropy-seed")
	}
	c := &Codec{key: append([]byte(nil), entropyKey...)}

	p16 := keyedShuffle(entropyKey, "nib16", base16Pool)
	copy(c.enc16[:], p16)
	for i := range c.dec16 {
		c.dec16[i] = -1
	}
	for i, ch := range c.enc16 {
		c.dec16[ch] = int8(i)
	}

	p64 := keyedShuffle(entropyKey, "sym64", base64Pool)
	copy(c.enc64[:], p64)
	for i := range c.dec64 {
		c.dec64[i] = -1
	}
	for i, ch := range c.enc64 {
		c.dec64[ch] = int8(i)
	}

	h := sha3.Sum256(append([]byte("stride|"), entropyKey...))
	c.sepStride = 5 + int(h[0]%5)
	c.sepOffset = int(h[1] % uint8(len(sepPool)))
	return c
}

// randomizePayload prepends a fresh 8B CSPRNG IV and XOR-masks payload with SHAKE256(key || IV).
func (c *Codec) randomizePayload(raw []byte) []byte {
	out := make([]byte, codecIVSize+len(raw))
	_, _ = rand.Read(out[:codecIVSize])
	shake := sha3.NewSHAKE256()
	shake.Write([]byte("mirage-v2-iv-stream|"))
	shake.Write(c.key)
	shake.Write(out[:codecIVSize])
	mask := make([]byte, len(raw))
	_, _ = shake.Read(mask)
	for i := range raw {
		out[codecIVSize+i] = raw[i] ^ mask[i]
	}
	return out
}

func (c *Codec) derandomizePayload(framed []byte) ([]byte, error) {
	if len(framed) < codecIVSize {
		return nil, ErrDecodeFailed
	}
	iv := framed[:codecIVSize]
	masked := framed[codecIVSize:]
	shake := sha3.NewSHAKE256()
	shake.Write([]byte("mirage-v2-iv-stream|"))
	shake.Write(c.key)
	shake.Write(iv)
	mask := make([]byte, len(masked))
	_, _ = shake.Read(mask)
	out := make([]byte, len(masked))
	for i := range masked {
		out[i] = masked[i] ^ mask[i]
	}
	return out, nil
}

// Encode transforms raw ciphertext bytes into a fresh, non-correlatable, entropy-controlled wire payload.
func (c *Codec) Encode(mode Mode, raw []byte) []byte {
	switch mode {
	case ModeRaw:
		return append([]byte(nil), raw...)
	case ModeASCIIPrintable:
		return c.encodeASCII16(c.randomizePayload(raw))
	case ModeJSONMimic:
		framed := c.randomizePayload(raw)
		inner := c.encodeBalanced64(framed)
		// Randomize JSON wrapper metadata using the per-message IV bytes so no two envelopes look identical.
		ev := jsonEvents[int(framed[0])%len(jsonEvents)]
		reg := jsonRegions[int(framed[1])%len(jsonRegions)]
		sdk := jsonSDKs[int(framed[2])%len(jsonSDKs)]
		seqNum := binary.BigEndian.Uint16(framed[3:5])
		chunkSize := 36 + int(framed[5]%29) // 36..64 chars per chunk

		var buf bytes.Buffer
		buf.Grow(len(inner) + 128)
		fmt.Fprintf(&buf, `{"event":"%s","sdk":"%s","region":"%s","seq":%d,"samples":["`, ev, sdk, reg, seqNum)
		for i := 0; i < len(inner); i += chunkSize {
			if i > 0 {
				buf.WriteString(`","`)
			}
			end := i + chunkSize
			if end > len(inner) {
				end = len(inner)
			}
			buf.Write(inner[i:end])
		}
		buf.WriteString(`"],"ok":true}`)
		return buf.Bytes()
	case ModeBalanced:
		return c.encodeBalanced64(c.randomizePayload(raw))
	default:
		return append([]byte(nil), raw...)
	}
}

// Decode recovers the original ciphertext bytes from the randomized entropy-shaped wire payload.
func (c *Codec) Decode(mode Mode, shaped []byte) ([]byte, error) {
	switch mode {
	case ModeRaw:
		return append([]byte(nil), shaped...), nil
	case ModeASCIIPrintable:
		framed, err := c.decodeASCII16(shaped)
		if err != nil {
			return nil, err
		}
		return c.derandomizePayload(framed)
	case ModeJSONMimic:
		const marker = `"samples":["`
		start := bytes.Index(shaped, []byte(marker))
		if start < 0 {
			return nil, ErrDecodeFailed
		}
		rest := shaped[start+len(marker):]
		end := bytes.Index(rest, []byte(`"]`))
		if end < 0 {
			return nil, ErrDecodeFailed
		}
		joined := bytes.ReplaceAll(rest[:end], []byte(`","`), nil)
		framed, err := c.decodeBalanced64(joined)
		if err != nil {
			return nil, err
		}
		return c.derandomizePayload(framed)
	case ModeBalanced:
		framed, err := c.decodeBalanced64(shaped)
		if err != nil {
			return nil, err
		}
		return c.derandomizePayload(framed)
	default:
		return nil, ErrDecodeFailed
	}
}

func (c *Codec) encodeASCII16(raw []byte) []byte {
	out := make([]byte, 0, len(raw)*2+len(raw)/2+4)
	charCount := 0
	sepIdx := c.sepOffset
	for _, b := range raw {
		hi := b >> 4
		lo := b & 0x0F
		out = append(out, c.enc16[hi])
		charCount++
		if charCount%c.sepStride == 0 {
			out = append(out, sepPool[sepIdx%len(sepPool)])
			sepIdx++
		}
		out = append(out, c.enc16[lo])
		charCount++
		if charCount%c.sepStride == 0 {
			out = append(out, sepPool[sepIdx%len(sepPool)])
			sepIdx++
		}
	}
	return out
}

func (c *Codec) decodeASCII16(shaped []byte) ([]byte, error) {
	nibbles := make([]byte, 0, len(shaped))
	for _, ch := range shaped {
		if ch == ' ' || ch == '-' || ch == '_' || ch == '.' || ch == '\n' || ch == '\r' {
			continue
		}
		v := c.dec16[ch]
		if v < 0 {
			return nil, ErrDecodeFailed
		}
		nibbles = append(nibbles, byte(v))
	}
	if len(nibbles)%2 != 0 {
		return nil, ErrDecodeFailed
	}
	out := make([]byte, len(nibbles)/2)
	for i := 0; i < len(out); i++ {
		out[i] = (nibbles[2*i] << 4) | nibbles[2*i+1]
	}
	return out, nil
}

func (c *Codec) encodeBalanced64(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	out := make([]byte, 0, ((len(raw)+2)/3)*4)
	i := 0
	for i+3 <= len(raw) {
		v := uint32(raw[i])<<16 | uint32(raw[i+1])<<8 | uint32(raw[i+2])
		out = append(out,
			c.enc64[(v>>18)&0x3F],
			c.enc64[(v>>12)&0x3F],
			c.enc64[(v>>6)&0x3F],
			c.enc64[v&0x3F],
		)
		i += 3
	}
	rem := len(raw) - i
	if rem == 1 {
		v := uint32(raw[i]) << 16
		out = append(out, c.enc64[(v>>18)&0x3F], c.enc64[(v>>12)&0x3F], '=', '=')
	} else if rem == 2 {
		v := uint32(raw[i])<<16 | uint32(raw[i+1])<<8
		out = append(out, c.enc64[(v>>18)&0x3F], c.enc64[(v>>12)&0x3F], c.enc64[(v>>6)&0x3F], '=')
	}
	return out
}

func (c *Codec) decodeBalanced64(shaped []byte) ([]byte, error) {
	if len(shaped) == 0 {
		return []byte{}, nil
	}
	if len(shaped)%4 != 0 {
		return nil, ErrDecodeFailed
	}
	out := make([]byte, 0, (len(shaped)/4)*3)
	for i := 0; i < len(shaped); i += 4 {
		c0, c1, c2, c3 := shaped[i], shaped[i+1], shaped[i+2], shaped[i+3]
		v0, v1 := c.dec64[c0], c.dec64[c1]
		if v0 < 0 || v1 < 0 {
			return nil, ErrDecodeFailed
		}
		if c2 == '=' && c3 == '=' {
			v := uint32(v0)<<18 | uint32(v1)<<12
			out = append(out, byte(v>>16))
		} else if c3 == '=' {
			v2 := c.dec64[c2]
			if v2 < 0 {
				return nil, ErrDecodeFailed
			}
			v := uint32(v0)<<18 | uint32(v1)<<12 | uint32(v2)<<6
			out = append(out, byte(v>>16), byte(v>>8))
		} else {
			v2, v3 := c.dec64[c2], c.dec64[c3]
			if v2 < 0 || v3 < 0 {
				return nil, ErrDecodeFailed
			}
			v := uint32(v0)<<18 | uint32(v1)<<12 | uint32(v2)<<6 | uint32(v3)
			out = append(out, byte(v>>16), byte(v>>8), byte(v))
		}
	}
	return out, nil
}
