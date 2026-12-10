package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/mirage-vpn/mirage/pkg/routing"
	"github.com/mirage-vpn/mirage/pkg/session"
)

// LocalProxy accepts both SOCKS5 (RFC 1928: TCP CONNECT + UDP ASSOCIATE!) and HTTP CONNECT
// on a single local port and tunnels all connections over a hot-swappable MIRAGE SCL Session.
// When the underlying session expires (idle TTL, server restart, failover), SwapSession atomically
// attaches the freshly re-handshaked session WITHOUT restarting LocalProxy!
type LocalProxy struct {
	sessMu   sync.RWMutex
	Session  *session.Session
	BypassRU bool // Route Russian domestic domains/services directly, keeping VPN exit IP off domestic IP lists

	udpMu     sync.RWMutex
	udpRelays map[string]*socks5UDPRelay // target -> active relay
}

func NewLocalProxy(sess *session.Session) *LocalProxy {
	lp := &LocalProxy{
		Session:   sess,
		udpRelays: make(map[string]*socks5UDPRelay),
	}
	if sess != nil {
		sess.SetOnDatagram(lp.dispatchIncomingDatagram)
	}
	return lp
}

// CurrentSession returns the currently active SCL session (safe across background reconnects).
func (p *LocalProxy) CurrentSession() *session.Session {
	p.sessMu.RLock()
	defer p.sessMu.RUnlock()
	return p.Session
}

// SwapSession hot-swaps the active SCL session after automatic re-handshake (D1).
func (p *LocalProxy) SwapSession(newSess *session.Session) {
	if newSess != nil {
		newSess.SetOnDatagram(p.dispatchIncomingDatagram)
	}
	p.sessMu.Lock()
	p.Session = newSess
	p.sessMu.Unlock()
}

func (p *LocalProxy) Serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go p.handleClient(ctx, conn)
	}
}

func (p *LocalProxy) handleClient(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		p.handleSOCKS5(ctx, conn, br)
		return
	}
	p.handleHTTPConnect(ctx, conn, br)
}

func (p *LocalProxy) handleSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		lb, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, lb)
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
		if !isValidSOCKSDomain(host) {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	switch cmd {
	case 0x01: // TCP CONNECT
		if p.BypassRU && routing.ShouldBypassDirect(target) {
			directConn, dErr := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", target)
			if dErr != nil {
				_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			defer directConn.Close()
			if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
				return
			}
			pipeDirectBiDir(conn, br, directConn)
			return
		}
		sess := p.CurrentSession()
		if sess == nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		st, err := sess.OpenStream(ctx, target)
		if err != nil {
			// Retry once if the session was swapped mid-dial by automatic re-handshake!
			if next := p.CurrentSession(); next != nil && next != sess {
				st, err = next.OpenStream(ctx, target)
			}
		}
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer st.Close()
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		pipeBiDir(conn, br, st)

	case 0x03: // RFC 1928 UDP ASSOCIATE (tunnels DNS, VoIP, gaming & QUIC datagrams over MIRAGE SCL!)
		p.handleSOCKS5UDPAssociate(ctx, conn)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

type socks5UDPRelay struct {
	udpConn    *net.UDPConn
	clientMu   sync.RWMutex
	clientAddr *net.UDPAddr
}

func (p *LocalProxy) handleSOCKS5UDPAssociate(ctx context.Context, tcpCtrl net.Conn) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	bindAddr := udpConn.LocalAddr().(*net.UDPAddr)
	ip4 := bindAddr.IP.To4()
	reply := []byte{
		0x05, 0x00, 0x00, 0x01,
		ip4[0], ip4[1], ip4[2], ip4[3],
		byte(bindAddr.Port >> 8), byte(bindAddr.Port),
	}
	if _, err := tcpCtrl.Write(reply); err != nil {
		return
	}

	relay := &socks5UDPRelay{udpConn: udpConn}
	var ownedTargets []string
	var ownMu sync.Mutex

	defer func() {
		p.udpMu.Lock()
		for _, t := range ownedTargets {
			if p.udpRelays[t] == relay {
				delete(p.udpRelays, t)
			}
		}
		p.udpMu.Unlock()
	}()

	// Per RFC 1928 §7: UDP association terminates when the TCP control connection closes.
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_, _ = io.Copy(io.Discard, tcpCtrl)
		_ = udpConn.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, cliAddr, rErr := udpConn.ReadFromUDP(buf)
		if rErr != nil {
			return
		}
		target, payload, pErr := parseSOCKS5UDPPacket(buf[:n])
		if pErr != nil {
			continue
		}
		relay.clientMu.Lock()
		relay.clientAddr = cliAddr
		relay.clientMu.Unlock()

		p.udpMu.Lock()
		p.udpRelays[target] = relay
		p.udpMu.Unlock()

		ownMu.Lock()
		ownedTargets = append(ownedTargets, target)
		ownMu.Unlock()

		if sess := p.CurrentSession(); sess != nil {
			_ = sess.SendDatagram(target, payload)
		}
		select {
		case <-ctx.Done():
			return
		case <-doneCh:
			return
		default:
		}
	}
}

func (p *LocalProxy) dispatchIncomingDatagram(target string, payload []byte) {
	p.udpMu.RLock()
	relay := p.udpRelays[target]
	p.udpMu.RUnlock()
	if relay == nil {
		return
	}
	relay.clientMu.RLock()
	cliAddr := relay.clientAddr
	relay.clientMu.RUnlock()
	if cliAddr == nil {
		return
	}
	pkt, err := buildSOCKS5UDPPacket(target, payload)
	if err != nil {
		return
	}
	_, _ = relay.udpConn.WriteToUDP(pkt, cliAddr)
}

func parseSOCKS5UDPPacket(b []byte) (target string, payload []byte, err error) {
	if len(b) < 7 || b[0] != 0 || b[1] != 0 || b[2] != 0 { // RSV=0, FRAG=0 (no fragmentation)
		return "", nil, errors.New("invalid socks5 udp header")
	}
	var host string
	off := 4
	switch b[3] {
	case 0x01: // IPv4
		if len(b) < off+6 {
			return "", nil, errors.New("short ipv4 udp packet")
		}
		host = net.IP(b[off : off+4]).String()
		off += 4
	case 0x03: // Domain
		dlen := int(b[off])
		off++
		if len(b) < off+dlen+2 {
			return "", nil, errors.New("short domain udp packet")
		}
		host = string(b[off : off+dlen])
		if !isValidSOCKSDomain(host) {
			return "", nil, errors.New("invalid socks5 udp domain")
		}
		off += dlen
	case 0x04: // IPv6
		if len(b) < off+18 {
			return "", nil, errors.New("short ipv6 udp packet")
		}
		host = net.IP(b[off : off+16]).String()
		off += 16
	default:
		return "", nil, errors.New("unsupported socks5 udp atyp")
	}
	port := binary.BigEndian.Uint16(b[off : off+2])
	off += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), b[off:], nil
}

// isValidSOCKSDomain accepts only LDH hostnames (plus '_'), rejecting brackets, colons, NUL,
// whitespace and other bytes that would make the target string ambiguous downstream
// (e.g. "[x]" being re-parsed as a different host by net.SplitHostPort). Found by fuzzing.
func isValidSOCKSDomain(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		default:
			return false
		}
	}
	return true
}

func buildSOCKS5UDPPacket(target string, payload []byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 10+len(host)+len(payload))
	out = append(out, 0x00, 0x00, 0x00) // RSV(2) + FRAG(1)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, 0x01)
			out = append(out, ip4...)
		} else {
			out = append(out, 0x04)
			out = append(out, ip.To16()...)
		}
	} else {
		out = append(out, 0x03, byte(len(host)))
		out = append(out, []byte(host)...)
	}
	out = append(out, byte(port>>8), byte(port))
	out = append(out, payload...)
	return out, nil
}

func (p *LocalProxy) handleHTTPConnect(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		_, _ = conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"))
		return
	}
	target := req.Host
	if _, _, splitErr := net.SplitHostPort(target); splitErr != nil {
		target = net.JoinHostPort(target, "443")
	}
	if p.BypassRU && routing.ShouldBypassDirect(target) {
		directConn, dErr := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", target)
		if dErr != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
			return
		}
		defer directConn.Close()
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		pipeDirectBiDir(conn, br, directConn)
		return
	}
	sess := p.CurrentSession()
	if sess == nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	st, err := sess.OpenStream(ctx, target)
	if err != nil {
		if next := p.CurrentSession(); next != nil && next != sess {
			st, err = next.OpenStream(ctx, target)
		}
	}
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	defer st.Close()

	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	pipeBiDir(conn, br, st)
}

func pipeDirectBiDir(conn net.Conn, br *bufio.Reader, dst net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dst, br)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, dst)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func pipeBiDir(conn net.Conn, br *bufio.Reader, st *session.Stream) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(st, br); err != nil {
			_ = st.Close()
			_ = conn.Close()
			return
		}
		_ = st.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(conn, st); err != nil {
			_ = conn.Close()
			_ = st.Close()
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// DialSOCKS5 opens a tunneled TCP stream via LocalProxy.
func DialSOCKS5(proxyAddr, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var gResp [2]byte
	if _, err := io.ReadFull(conn, gResp[:]); err != nil || gResp[0] != 0x05 || gResp[1] != 0x00 {
		_ = conn.Close()
		return nil, errors.New("socks5 auth rejected")
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, []byte(host)...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var rHdr [4]byte
	if _, err := io.ReadFull(conn, rHdr[:]); err != nil || rHdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: status=%d err=%v", rHdr[1], err)
	}
	switch rHdr[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, conn, 6)
	case 0x04:
		_, _ = io.CopyN(io.Discard, conn, 18)
	case 0x03:
		var lb [1]byte
		_, _ = io.ReadFull(conn, lb[:])
		_, _ = io.CopyN(io.Discard, conn, int64(lb[0])+2)
	}
	return conn, nil
}

// AssociateSOCKS5UDP opens an RFC 1928 UDP ASSOCIATE relay on LocalProxy and returns (tcpCtrl, udpRelayAddr).
func AssociateSOCKS5UDP(proxyAddr string) (net.Conn, *net.UDPAddr, error) {
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, nil, err
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	var gResp [2]byte
	if _, err := io.ReadFull(conn, gResp[:]); err != nil || gResp[1] != 0x00 {
		_ = conn.Close()
		return nil, nil, errors.New("socks5 auth failed")
	}
	// CMD=0x03 (UDP ASSOCIATE), 0.0.0.0:0
	if _, err := conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	var resp [10]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 || resp[3] != 0x01 {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("socks5 udp associate failed: rep=%d err=%v", resp[1], err)
	}
	ip := net.IPv4(resp[4], resp[5], resp[6], resp[7])
	port := int(binary.BigEndian.Uint16(resp[8:10]))
	return conn, &net.UDPAddr{IP: ip, Port: port}, nil
}
