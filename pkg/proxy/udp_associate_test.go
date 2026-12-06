package proxy

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
)

func TestSOCKS5UDPAssociateEndToEndDatagramTunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start a real local UDP echo server simulating an external DNS / game / VoIP destination.
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, rErr := udpEcho.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(append([]byte("UDP-ECHO:"), buf[:n]...), raddr)
		}
	}()

	// Launch MIRAGE Server + Client with SOCKS5 LocalProxy.
	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()

	tmpSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	srvAddr := tmpSrv.Addr().String()
	_ = tmpSrv.Close()

	srv, err := NewServer(ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
		PolicyPreset:        "default",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	tmpProxy, _ := net.Listen("tcp", "127.0.0.1:0")
	proxyAddr := tmpProxy.Addr().String()
	_ = tmpProxy.Close()

	cli, err := NewClient(ClientConfig{
		LocalProxy:  proxyAddr,
		CarrierMode: "sub16k-http",
		ServerAddr:  srvAddr,
		DecoyHost:   "cdn.edge-metrics.net",
		Workers:     2,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = cli.Start(ctx) }()
	time.Sleep(150 * time.Millisecond)

	// Open RFC 1928 SOCKS5 UDP ASSOCIATE!
	tcpCtrl, udpRelayAddr, err := AssociateSOCKS5UDP(proxyAddr)
	if err != nil {
		t.Fatalf("AssociateSOCKS5UDP failed: %v", err)
	}
	defer tcpCtrl.Close()

	appUDP, err := net.DialUDP("udp4", nil, udpRelayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer appUDP.Close()

	// Send SOCKS5-framed UDP datagram through MIRAGE tunnel to udpEcho!
	msg := []byte("dns-query-payload-42")
	pkt, err := buildSOCKS5UDPPacket(udpEcho.LocalAddr().String(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := appUDP.Write(pkt); err != nil {
		t.Fatal(err)
	}

	// Keep an ephemeral poll wakeup via a short active wait if needed; SendDatagram wakes worker 0 automatically,
	// wait for the tunneled UDP response!
	_ = appUDP.SetReadDeadline(time.Now().Add(4 * time.Second))
	respBuf := make([]byte, 4096)
	n, err := appUDP.Read(respBuf)
	if err != nil {
		t.Fatalf("failed to receive tunneled UDP response via SOCKS5 UDP ASSOCIATE: %v", err)
	}
	fromTarget, gotPayload, err := parseSOCKS5UDPPacket(respBuf[:n])
	if err != nil {
		t.Fatalf("parse SOCKS5 UDP reply: %v", err)
	}
	want := append([]byte("UDP-ECHO:"), msg...)
	if !bytes.Equal(gotPayload, want) {
		t.Fatalf("UDP echo mismatch: from=%s got=%q want=%q", fromTarget, gotPayload, want)
	}
	t.Logf("SOCKS5 UDP ASSOCIATE verified end-to-end: sent %q -> received %q from %s", msg, gotPayload, fromTarget)
}
