package session

import (
	"encoding/binary"
	"errors"
)

// FrameType identifies the SCL frame kind inside an AEAD-protected wire packet.
type FrameType uint8

const (
	FrameStreamOpen    FrameType = 0x01
	FrameStreamOpenOK  FrameType = 0x02
	FrameStreamOpenErr FrameType = 0x03
	FrameStreamData    FrameType = 0x04
	FrameStreamClose   FrameType = 0x05
	FrameDatagram      FrameType = 0x06
	FrameAck           FrameType = 0x07
	FrameChaff         FrameType = 0x08
	FrameMorphUpdate   FrameType = 0x09
	FrameRekey         FrameType = 0x0A
	FramePing          FrameType = 0x0B
	FramePong          FrameType = 0x0C
	FrameSessionClose  FrameType = 0x0D
	FrameASNReport     FrameType = 0x0E // Anonymous client -> server ASN strategy telemetry (no IP/UserID!)
	FrameMigrateHint   FrameType = 0x0F // Proactive ProbeSentinel early-warning endpoint migration hint!
	FrameStreamWindow  FrameType = 0x10 // Cumulative byte limit, negotiated in StreamOpen/StreamOpenOK.
)

const frameHeaderSize = 1 + 4 + 8 + 2 // Type(1) + StreamID(4) + SeqOrOffset(8) + Len(2) = 15B

var (
	ErrMalformedFrame = errors.New("mirage/session: malformed SCL frame")
	ErrFrameTooLarge  = errors.New("mirage/session: frame payload exceeds uint16")
)

// Frame is a single logical control or data unit decoupled from any underlying TCP/UDP socket.
type Frame struct {
	Type        FrameType
	StreamID    uint32
	SeqOrOffset uint64
	Payload     []byte
}

// MarshalFrames serializes one or more SCL frames into a single contiguous buffer.
func MarshalFrames(frames ...Frame) ([]byte, error) {
	total := 0
	for _, f := range frames {
		if len(f.Payload) > 65535 {
			return nil, ErrFrameTooLarge
		}
		total += frameHeaderSize + len(f.Payload)
	}
	buf := make([]byte, total)
	off := 0
	for _, f := range frames {
		buf[off] = byte(f.Type)
		binary.BigEndian.PutUint32(buf[off+1:off+5], f.StreamID)
		binary.BigEndian.PutUint64(buf[off+5:off+13], f.SeqOrOffset)
		binary.BigEndian.PutUint16(buf[off+13:off+15], uint16(len(f.Payload)))
		copy(buf[off+15:], f.Payload)
		off += frameHeaderSize + len(f.Payload)
	}
	return buf, nil
}

// UnmarshalFrames decodes all SCL frames from a decrypted AEAD plaintext buffer.
func UnmarshalFrames(data []byte) ([]Frame, error) {
	var out []Frame
	off := 0
	for off < len(data) {
		if len(data)-off < frameHeaderSize {
			return nil, ErrMalformedFrame
		}
		ft := FrameType(data[off])
		sid := binary.BigEndian.Uint32(data[off+1 : off+5])
		seq := binary.BigEndian.Uint64(data[off+5 : off+13])
		plen := int(binary.BigEndian.Uint16(data[off+13 : off+15]))
		off += frameHeaderSize
		if len(data)-off < plen {
			return nil, ErrMalformedFrame
		}
		payload := make([]byte, plen)
		copy(payload, data[off:off+plen])
		off += plen
		out = append(out, Frame{
			Type:        ft,
			StreamID:    sid,
			SeqOrOffset: seq,
			Payload:     payload,
		})
	}
	return out, nil
}

// EncodeDatagramPayload packs target address + UDP payload into FrameDatagram.Payload.
func EncodeDatagramPayload(target string, data []byte) ([]byte, error) {
	if len(target) > 65535 || 2+len(target)+len(data) > 65535 {
		return nil, ErrFrameTooLarge
	}
	out := make([]byte, 2+len(target)+len(data))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(target)))
	copy(out[2:2+len(target)], target)
	copy(out[2+len(target):], data)
	return out, nil
}

// DecodeDatagramPayload unpacks target address + UDP payload from FrameDatagram.Payload.
func DecodeDatagramPayload(buf []byte) (string, []byte, error) {
	if len(buf) < 2 {
		return "", nil, ErrMalformedFrame
	}
	tlen := int(binary.BigEndian.Uint16(buf[0:2]))
	if len(buf) < 2+tlen {
		return "", nil, ErrMalformedFrame
	}
	target := string(buf[2 : 2+tlen])
	data := append([]byte(nil), buf[2+tlen:]...)
	return target, data, nil
}
