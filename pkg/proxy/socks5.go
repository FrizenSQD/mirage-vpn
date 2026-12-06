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

	"github.com/mirage-vpn/mirage/pkg/session"
)

// LocalProxy accepts both SOCKS5 (RFC 1928) and HTTP CONNECT on a single local port
// and tunnels every connection over a socket-independent MIRAGE SCL Session.
type LocalProxy struct {
	Session *session.Session
}

func NewLocalProxy(sess *session.Session) *LocalProxy {
	return &LocalProxy{Session: sess}
}

func (p *LocalProxy) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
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
	// Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Select No-Auth (0x00).
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // Only CONNECT (TCP) supported on stream port
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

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

	st, err := p.Session.OpenStream(ctx, target)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer st.Close()

	// Success reply.
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipeBiDir(conn, br, st)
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
	st, err := p.Session.OpenStream(ctx, target)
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

func pipeBiDir(conn net.Conn, br *bufio.Reader, st *session.Stream) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(st, br)
		_ = st.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, st)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// DialSOCKS5 is a helper used by tests and CLI tools to open a tunneled TCP stream via LocalProxy.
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
	// Greeting
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var gResp [2]byte
	if _, err := io.ReadFull(conn, gResp[:]); err != nil || gResp[0] != 0x05 || gResp[1] != 0x00 {
		_ = conn.Close()
		return nil, errors.New("socks5 auth rejected")
	}
	// CONNECT request (Domain type 0x03)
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
	// Drain BND.ADDR + BND.PORT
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
