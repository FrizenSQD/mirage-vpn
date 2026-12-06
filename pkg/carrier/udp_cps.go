package carrier

import (
	"context"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

const (
	carrierTagUDP      = "udp-cps"
	udpTypeHandshake   = 0xA1
	udpTypeAccept      = 0xA2
	udpTypeData        = 0xA3
	udpHeaderBucketSec = 60
)

// BuildCPSDecoys generates AmneziaWG 2.0-style Custom Protocol Signature (I1-I3) decoy UDP packets:
//   - I1: Valid QUIC v1 Initial Long Header structure (~1200 bytes)
//   - I2: Valid DNS Standard Query (RFC 1035) for decoyHost
//   - I3: Valid STUN Binding Request (RFC 5389)
func BuildCPSDecoys(decoyHost string) [][]byte {
	if decoyHost == "" {
		decoyHost = "www.google.com"
	}
	return [][]byte{
		buildQUICInitialDecoy(),
		buildDNSQueryDecoy(decoyHost),
		buildSTUNBindingDecoy(),
	}
}

func buildQUICInitialDecoy() []byte {
	pkt := make([]byte, 1200)
	_, _ = rand.Read(pkt)
	pkt[0] = 0xC3
	binary.BigEndian.PutUint32(pkt[1:5], 0x00000001)
	pkt[5] = 8
	pkt[14] = 8
	pkt[23] = 0
	return pkt
}

func buildDNSQueryDecoy(host string) []byte {
	var pkt []byte
	var tx [2]byte
	_, _ = rand.Read(tx[:])
	pkt = append(pkt, tx[0], tx[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00, 0x00, 0x01, 0x00, 0x01)
	return pkt
}

func buildSTUNBindingDecoy() []byte {
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000)
	binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442)
	_, _ = rand.Read(pkt[8:20])
	return pkt
}

func udpOuterKey(x25519Pub []byte) []byte {
	h := sha3.New256()
	h.Write([]byte("mirage-v4-udp-outer|"))
	h.Write(x25519Pub)
	return h.Sum(nil)
}

func dynamicUDPHeader(key []byte, bucket int64) [4]byte {
	h := sha3.New256()
	h.Write([]byte("mirage-v2-udp-hdr|"))
	h.Write(key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(bucket))
	h.Write(b[:])
	sum := h.Sum(nil)
	var out [4]byte
	copy(out[:], sum[:4])
	return out
}

func matchDynamicUDPHeader(key []byte, hdr []byte, now time.Time) bool {
	if len(hdr) != 4 {
		return false
	}
	base := now.Unix() / udpHeaderBucketSec
	for d := int64(-5); d <= 5; d++ {
		exp := dynamicUDPHeader(key, base+d)
		if hdr[0] == exp[0] && hdr[1] == exp[1] && hdr[2] == exp[2] && hdr[3] == exp[3] {
			return true
		}
	}
	return false
}

func wrapUDPPacket(psk []byte, pktType byte, payload []byte) []byte {
	hdr := dynamicUDPHeader(psk, time.Now().Unix()/udpHeaderBucketSec)
	var rb [1]byte
	_, _ = rand.Read(rb[:])
	junkLen := 8 + int(rb[0]%29)
	junk := make([]byte, junkLen)
	_, _ = rand.Read(junk)

	maskByte := hdr[0] ^ hdr[3]
	out := make([]byte, 0, 4+2+junkLen+len(payload))
	out = append(out, hdr[:]...)
	out = append(out, byte(junkLen)^maskByte, pktType^(hdr[1]^hdr[2]))
	out = append(out, junk...)
	out = append(out, payload...)
	return out
}

func unwrapUDPPacket(psk []byte, raw []byte, now time.Time) (pktType byte, payload []byte, ok bool) {
	if len(raw) < 7 || !matchDynamicUDPHeader(psk, raw[:4], now) {
		return 0, nil, false
	}
	maskByte := raw[0] ^ raw[3]
	junkLen := int(raw[4] ^ maskByte)
	pktType = raw[5] ^ (raw[1] ^ raw[2])
	if len(raw) < 6+junkLen {
		return 0, nil, false
	}
	return pktType, raw[6+junkLen:], true
}

// UDPCPSServer listens on UDP, silently dropping all unauthorized probes (0-byte response),
// and routes data packets via randomized per-packet masked SessionID tags (zero cleartext SessionID on wire!).
type UDPCPSServer struct {
	Store            *SessionStore
	SilentDropsCount atomic.Uint64
	PacketsHandled   atomic.Uint64

	peerMu sync.RWMutex
	peers  map[[mcrypto.SessionIDSize]byte]*net.UDPAddr
}

func NewUDPCPSServer(store *SessionStore) *UDPCPSServer {
	return &UDPCPSServer{
		Store: store,
		peers: make(map[[mcrypto.SessionIDSize]byte]*net.UDPAddr),
	}
}

func (s *UDPCPSServer) Serve(ctx context.Context, conn *net.UDPConn) error {
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	outerKey := udpOuterKey(s.Store.Identity.X25519Priv.PublicKey().Bytes())
	buf := make([]byte, 65535)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		pktType, payload, ok := unwrapUDPPacket(outerKey, buf[:n], time.Now())
		if !ok {
			s.SilentDropsCount.Add(1)
			continue
		}
		s.PacketsHandled.Add(1)
		switch pktType {
		case udpTypeHandshake:
			if len(payload) < 2 {
				s.SilentDropsCount.Add(1)
				continue
			}
			tokLen := int(payload[0])
			if (tokLen != mcrypto.StealthTokenSize && tokLen != mcrypto.SealedUserTokenSize) || len(payload) < 1+tokLen+1 {
				s.SilentDropsCount.Add(1)
				continue
			}
			tok := payload[1 : 1+tokLen]
			auth := s.Store.VerifyStealthAccess(carrierTagUDP, tok, time.Now())
			if !auth.Allowed {
				s.SilentDropsCount.Add(1)
				continue
			}
			polBytes, _ := s.Store.DefaultPolicy.Marshal()
			acceptWire, keys, sid, clientMeta, hsErr := mcrypto.ServerProcessHandshakeWithAuth(s.Store.Identity, auth.AuthKey, payload[1+tokLen:], polBytes)
			if hsErr != nil {
				s.SilentDropsCount.Add(1)
				continue
			}
			sess, sErr := session.NewSession(sid, keys, false, s.Store.DefaultPolicy)
			if sErr != nil {
				continue
			}
			s.Store.PutForUser(sess, auth.UserID, auth.HasUser, clientMeta)
			s.peerMu.Lock()
			s.peers[sid] = remote
			s.peerMu.Unlock()

			resp := wrapUDPPacket(outerKey, udpTypeAccept, acceptWire)
			_, _ = conn.WriteToUDP(resp, remote)

			go s.pumpDownlink(ctx, conn, sess, outerKey)

		case udpTypeData:
			if len(payload) < mcrypto.UDPRouteSize+mcrypto.WireOverhead {
				s.SilentDropsCount.Add(1)
				continue
			}
			sid, rErr := mcrypto.UnmaskUDPSessionRoute(outerKey, payload[:mcrypto.UDPRouteSize])
			if rErr != nil {
				s.SilentDropsCount.Add(1)
				continue
			}
			sess := s.Store.Get(sid)
			if sess == nil {
				s.SilentDropsCount.Add(1)
				continue
			}
			// SECURITY (D3): NEVER update the downlink peer address before AEAD + anti-replay verification!
			// A replayed or spoofed UDP packet from an attacker's IP must NOT hijack or sever the victim's session!
			accepted, isReplay, iErr := sess.IngestWirePacketDetailed(payload[mcrypto.UDPRouteSize:])
			if iErr != nil || !accepted || isReplay {
				s.SilentDropsCount.Add(1)
				continue
			}
			s.peerMu.Lock()
			s.peers[sid] = remote
			s.peerMu.Unlock()
		}
	}
}

// PeerAddr returns the current authenticated downlink UDP address for sid (used in security tests).
func (s *UDPCPSServer) PeerAddr(sid [mcrypto.SessionIDSize]byte) *net.UDPAddr {
	s.peerMu.RLock()
	defer s.peerMu.RUnlock()
	return s.peers[sid]
}

func (s *UDPCPSServer) pumpDownlink(ctx context.Context, conn *net.UDPConn, sess *session.Session, outerKey []byte) {
	defer func() {
		s.peerMu.Lock()
		delete(s.peers, sess.ID)
		s.peerMu.Unlock()
	}()
	for {
		batch, err := sess.PopOutboundBatch(ctx, 1200, 100*time.Millisecond)
		if err != nil {
			return
		}
		s.peerMu.RLock()
		remote := s.peers[sess.ID]
		s.peerMu.RUnlock()
		if remote == nil {
			continue
		}
		for _, wire := range batch {
			wrapped := wrapUDPPacket(outerKey, udpTypeData, wire)
			_, _ = conn.WriteToUDP(wrapped, remote)
		}
	}
}

// UDPCPSClient transmits CPS I1-I3 decoys followed by unlinkable PQ-encrypted SCL traffic over UDP.
type UDPCPSClient struct {
	ServerAddr string
	DecoyHost  string
	Pub        *mcrypto.PublicBundle
}

func NewUDPCPSClient(serverAddr, decoyHost string, pub *mcrypto.PublicBundle) *UDPCPSClient {
	return &UDPCPSClient{
		ServerAddr: serverAddr,
		DecoyHost:  decoyHost,
		Pub:        pub,
	}
}

func (c *UDPCPSClient) HandshakeAndRun(ctx context.Context) (*session.Session, *net.UDPConn, error) {
	raddr, err := net.ResolveUDPAddr("udp", c.ServerAddr)
	if err != nil {
		return nil, nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, nil, err
	}

	for _, decoy := range BuildCPSDecoys(c.DecoyHost) {
		_, _ = conn.Write(decoy)
		time.Sleep(5 * time.Millisecond)
	}

	var sid [mcrypto.SessionIDSize]byte
	_, _ = rand.Read(sid[:])
	initWire, cState, err := mcrypto.ClientStartHandshake(c.Pub, sid, []byte("mirage-v2-udp"))
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	tok, err := c.Pub.GenerateKnockToken(carrierTagUDP, time.Now())
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	outerKey := udpOuterKey(c.Pub.X25519Pub)
	hsPayload := make([]byte, 0, 1+len(tok)+len(initWire))
	hsPayload = append(hsPayload, byte(len(tok)))
	hsPayload = append(hsPayload, tok...)
	hsPayload = append(hsPayload, initWire...)
	wireInit := wrapUDPPacket(outerKey, udpTypeHandshake, hsPayload)
	if _, err := conn.Write(wireInit); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("udp-cps handshake timeout/blocked: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	pktType, acceptWire, ok := unwrapUDPPacket(outerKey, buf[:n], time.Now())
	if !ok || pktType != udpTypeAccept {
		_ = conn.Close()
		return nil, nil, errors.New("udp-cps invalid accept packet")
	}
	keys, serverMeta, err := mcrypto.ClientFinishHandshake(cState, acceptWire)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	pol, pErr := shaper.UnmarshalPolicy(serverMeta)
	if pErr != nil {
		pol = shaper.DefaultAntiTSPU()
	}
	sess, err := session.NewSession(sid, keys, true, pol)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	go func() {
		defer conn.Close()
		for {
			batch, bErr := sess.PopOutboundBatch(ctx, 1200, 100*time.Millisecond)
			if bErr != nil {
				return
			}
			for _, wire := range batch {
				route, rErr := mcrypto.MaskUDPSessionRoute(outerKey, sess.ID)
				if rErr != nil {
					continue
				}
				combined := make([]byte, 0, len(route)+len(wire))
				combined = append(combined, route[:]...)
				combined = append(combined, wire...)
				_, _ = conn.Write(wrapUDPPacket(outerKey, udpTypeData, combined))
			}
		}
	}()
	go func() {
		rbuf := make([]byte, 65535)
		for {
			rn, rErr := conn.Read(rbuf)
			if rErr != nil {
				return
			}
			pt, pl, valid := unwrapUDPPacket(outerKey, rbuf[:rn], time.Now())
			if valid && pt == udpTypeData {
				_ = sess.IngestWirePacket(pl)
			}
		}
	}()

	return sess, conn, nil
}
