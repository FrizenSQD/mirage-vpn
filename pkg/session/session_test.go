package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"math/big"
	"sync"
	"testing"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

func TestSCLContinuityUnderReorderingPacketLossAndMorphUpdate(t *testing.T) {
	srvID, err := mcrypto.GenerateServerIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var sid [mcrypto.SessionIDSize]byte
	_, _ = rand.Read(sid[:])

	initWire, cState, err := mcrypto.ClientStartHandshake(srvID.PublicBundle(), sid, nil)
	if err != nil {
		t.Fatal(err)
	}
	acceptWire, sKeys, gotSID, _, err := mcrypto.ServerProcessHandshake(srvID, initWire, nil)
	if err != nil {
		t.Fatal(err)
	}
	cKeys, _, err := mcrypto.ClientFinishHandshake(cState, acceptWire)
	if err != nil {
		t.Fatal(err)
	}

	pol := shaper.DefaultAntiTSPU()
	pol.JitterMinMs, pol.JitterMaxMs = 0, 0
	clientSess, err := NewSession(sid, cKeys, true, pol)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSess.Close()

	serverSess, err := NewSession(gotSID, sKeys, false, pol)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSess.Close()

	// Adversarial ephemeral transport simulator: drops 12% packets, randomly reorders batches!
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pump := func(src, dst *Session) {
		var buf [][]byte
		for {
			batch, err := src.PopOutboundBatch(ctx, 10000, 15*time.Millisecond)
			if err != nil {
				return
			}
			for _, pkt := range batch {
				// Simulate 12% packet drop (e.g. abrupt carrier death).
				n, _ := rand.Int(rand.Reader, big.NewInt(100))
				if n.Int64() < 12 {
					continue
				}
				buf = append(buf, pkt)
			}
			// Deliver in reverse order to stress out-of-order multi-carrier reassembly.
			for i := len(buf) - 1; i >= 0; i-- {
				_ = dst.IngestWirePacket(buf[i])
			}
			buf = buf[:0]
		}
	}
	go pump(clientSess, serverSess)
	go pump(serverSess, clientSess)

	// Server pushes a dynamic MorphPolicyUpdate (AnyTLS-style) mid-session!
	newPol := shaper.AggressiveSub16KB()
	newPol.JitterMinMs, newPol.JitterMaxMs = 0, 0
	if err := serverSess.PushMorphPolicy(newPol); err != nil {
		t.Fatal(err)
	}

	// Echo server over SCL stream.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, err := serverSess.AcceptStream(ctx)
		if err != nil {
			return
		}
		defer st.Close()
		_, _ = io.Copy(st, st)
	}()

	st, err := clientSess.OpenStream(ctx, "example.com:443")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Send 128 KB payload (8x larger than 16KB threshold!) across lossy out-of-order carriers.
	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)

	errCh := make(chan error, 1)
	go func() {
		_, wErr := st.Write(payload)
		_ = st.CloseWrite()
		errCh <- wErr
	}()

	echoed, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("Write: %v", wErr)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echoed payload mismatch: got %d bytes, want %d", len(echoed), len(payload))
	}

	cStats := clientSess.Stats()
	if clientSess.Policy().PolicyID != newPol.PolicyID {
		t.Fatalf("expected dynamic MorphPolicyUpdate ID=%d, got %d", newPol.PolicyID, clientSess.Policy().PolicyID)
	}
	t.Logf("128KB echoed reliably with 12%% drops & reverse reordering: sent=%d pkts, retrans=%d, policyUpdates=%d",
		cStats.PacketsSent, cStats.Retransmissions, cStats.PolicyUpdates)
	cancel()
	wg.Wait()
}

func TestReceiverCreditStopsWriterUntilRead(t *testing.T) {
	id, err := mcrypto.GenerateServerIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var sid [mcrypto.SessionIDSize]byte
	init, state, err := mcrypto.ClientStartHandshake(id.PublicBundle(), sid, nil)
	if err != nil {
		t.Fatal(err)
	}
	accept, keys, sid, _, err := mcrypto.ServerProcessHandshake(id, init, nil)
	if err != nil {
		t.Fatal(err)
	}
	clientKeys, _, err := mcrypto.ClientFinishHandshake(state, accept)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewSession(sid, clientKeys, true, shaper.MorphPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := NewSession(sid, keys, false, shaper.MorphPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = server.Close()
	})
	defer stop()
	var wg sync.WaitGroup
	pump := func(src, dst *Session) {
		defer wg.Done()
		for {
			batch, err := src.PopOutboundBatch(ctx, 8192, 20*time.Millisecond)
			if err != nil {
				return
			}
			for _, wire := range batch {
				if err := dst.IngestWirePacket(wire); err != nil {
					t.Errorf("valid packet: %v", err)
					return
				}
			}
		}
	}
	wg.Add(2)
	go pump(client, server)
	go pump(server, client)
	defer func() { cancel(); wg.Wait() }()
	reader, err := client.OpenStream(ctx, "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 3*streamReceiveWindow)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := writer.Write(payload)
		writeDone <- err
	}()

	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		reader.readMu.Lock()
		bytesReady := len(reader.readyBuf)
		reader.readMu.Unlock()
		if bytesReady >= streamReceiveWindow {
			if bytesReady != streamReceiveWindow {
				t.Fatalf("receiver exceeded window: %d bytes", bytesReady)
			}
			break
		}
		select {
		case err := <-writeDone:
			t.Fatalf("writer completed without receiver credit, err=%v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
	select {
	case err := <-writeDone:
		t.Fatalf("writer completed without a read, err=%v", err)
	default:
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("credit update did not sustain download, err=%v", err)
	}
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if retries := client.Stats().Retransmissions + server.Stats().Retransmissions; retries != 0 {
		t.Fatalf("application backpressure forced retransmits: %d", retries)
	}
}
