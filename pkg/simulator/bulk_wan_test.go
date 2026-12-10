package simulator

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/proxy"
)

func TestBulkDownlinkWAN(t *testing.T) {
	const payloadSize = 2 << 20
	for _, mode := range []string{"tls-mimic", "h2"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			payload := make([]byte, payloadSize)
			if _, err := rand.Read(payload); err != nil {
				t.Fatal(err)
			}
			origin, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			stopOrigin := context.AfterFunc(ctx, func() { _ = origin.Close() })
			defer stopOrigin()
			originDone := make(chan error, 1)
			go func() {
				conn, err := origin.Accept()
				if err != nil {
					originDone <- err
					return
				}
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				var req [1]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					originDone <- err
					return
				}
				_, err = io.Copy(conn, bytes.NewReader(payload))
				originDone <- err
			}()

			identity, err := mcrypto.GenerateServerIdentity()
			if err != nil {
				t.Fatal(err)
			}
			idCfg := identity.ExportConfig()
			const host = "wan.example.org"
			addr := reserveLocalAddr(t)
			srvCfg := proxy.ServerConfig{
				Identity: idCfg, SNIHost: host, AllowSelfSigned: true, AllowPrivateTargets: true,
			}
			if mode == "tls-mimic" {
				srvCfg.TLSListen = addr
			} else {
				srvCfg.H2Listen = addr
			}
			srv, err := proxy.NewServer(srvCfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			serverDone := make(chan error, 1)
			go func() { serverDone <- srv.Start(ctx) }()
			for {
				conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
				if err == nil {
					_ = conn.Close()
					break
				}
				select {
				case err := <-serverDone:
					t.Fatalf("server exited before listening: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(10 * time.Millisecond):
				}
			}

			wan, connections := startLatencyRelay(t, ctx, addr, 60*time.Millisecond)
			evade := false
			cli, err := proxy.NewClient(proxy.ClientConfig{
				CarrierMode: mode, Workers: 4, ServerAddr: wan, DecoyHost: host,
				TLSInsecure: true, Evade16KB: &evade, PSK: idCfg.PSK,
				X25519Pub: idCfg.X25519Pub, MLKEMPub: idCfg.MLKEMPub,
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			sess, err := cli.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			stopSession := context.AfterFunc(ctx, func() { _ = sess.Close() })
			defer stopSession()
			st, err := sess.OpenStream(ctx, origin.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			peer := srv.Store.Get(sess.ID)
			if peer == nil {
				t.Fatal("server session not found")
			}
			start := time.Now()
			if _, err := st.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if err := st.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(io.LimitReader(st, payloadSize+1))
			elapsed := time.Since(start)
			up, down := sess.Stats(), peer.Stats()
			retries := up.Retransmissions + down.Retransmissions
			sent := up.PacketsSent + down.PacketsSent
			retryPercent := 100 * float64(retries) / float64(sent)
			t.Logf("%d bytes in %s (%.1f KiB/s); %d/%d retransmissions (%.2f%%), client=%+v server=%+v, TCP connections=%d",
				len(got), elapsed.Round(time.Millisecond), float64(len(got))/1024/elapsed.Seconds(),
				retries, sent, retryPercent, up, down, connections.Load())
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("download incomplete or corrupt: got %d of %d bytes, read=%v, context=%v",
					len(got), len(payload), err, ctx.Err())
			}
			select {
			case err := <-originDone:
				if err != nil {
					t.Fatalf("origin: %v", err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if elapsed > 12*time.Second || retryPercent > 2 {
				t.Fatalf("lossless WAN regression: elapsed=%v and retransmits=%.2f%%", elapsed, retryPercent)
			}
		})
	}
}

type delayedTCPChunk struct {
	data []byte
	due  time.Time
}

// A pipelined delay line: bytes are independently scheduled for delivery
// 30ms after they enter it. Sleeping for each Read in the copy loop would impose
// an artificial per-socket bitrate cap (one TCP chunk every 30ms).
func startLatencyRelay(t *testing.T, ctx context.Context, upstream string, rtt time.Duration) (string, *atomic.Uint64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dials := new(atomic.Uint64)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			go func() {
				defer client.Close()
				timer := time.NewTimer(rtt)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					return
				}
				server, err := (&net.Dialer{}).DialContext(ctx, "tcp", upstream)
				if err != nil {
					return
				}
				defer server.Close()
				linkCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				stop := context.AfterFunc(linkCtx, func() {
					_ = client.Close()
					_ = server.Close()
				})
				defer stop()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					delayTCPDirection(linkCtx, cancel, server, client, rtt/2)
				}()
				go func() {
					defer wg.Done()
					delayTCPDirection(linkCtx, cancel, client, server, rtt/2)
				}()
				wg.Wait()
			}()
		}
	}()
	return ln.Addr().String(), dials
}

func delayTCPDirection(ctx context.Context, cancel context.CancelFunc, dst, src net.Conn, delay time.Duration) {
	chunks := make(chan delayedTCPChunk, 128)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(chunks)
		for {
			buf := make([]byte, 8192)
			n, err := src.Read(buf)
			if n > 0 {
				select {
				case chunks <- delayedTCPChunk{data: buf[:n], due: time.Now().Add(delay)}:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() { <-done }()
	for {
		select {
		case <-ctx.Done():
			return
		case chunk, ok := <-chunks:
			if !ok {
				if tcp, ok := dst.(*net.TCPConn); ok {
					_ = tcp.CloseWrite()
				}
				return
			}
			if pause := time.Until(chunk.due); pause > 0 {
				timer := time.NewTimer(pause)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			if _, err := dst.Write(chunk.data); err != nil {
				cancel()
				return
			}
		}
	}
}
