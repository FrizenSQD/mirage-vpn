package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
)

func TestSSRFProtectionBlocksLoopbackMetadataAndPrivateRanges(t *testing.T) {
	dp := DefaultDialPolicy()
	if dp.AllowPrivateAndLoopback {
		t.Fatal("default DialPolicy MUST block private and loopback addresses")
	}

	blockedTargets := []string{
		"127.0.0.1:22",
		"127.0.0.1:8080",
		"[::1]:6379",
		"localhost:80",
		"169.254.169.254:80", // AWS/GCP/Azure Cloud IMDS!
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:80",
		"100.64.0.1:80",      // CGNAT
		"0.0.0.0:80",
	}

	for _, target := range blockedTargets {
		_, _, err := dp.ResolveAndValidate(context.Background(), target)
		if !errors.Is(err, ErrTargetBlockedSSRF) {
			t.Fatalf("SECURITY FAILURE: SSRF target %q was NOT blocked (err=%v)", target, err)
		}
	}

	// Valid public IP must pass validation.
	ip, port, err := dp.ResolveAndValidate(context.Background(), "1.1.1.1:443")
	if err != nil || ip != "1.1.1.1" || port != 443 {
		t.Fatalf("expected public IP 1.1.1.1:443 to pass, got ip=%s port=%d err=%v", ip, port, err)
	}
}

func TestServerRefusesSilentSelfSignedTLSByDefault(t *testing.T) {
	id, _ := mcrypto.GenerateServerIdentity()
	srv, err := NewServer(ServerConfig{
		Identity:        id.ExportConfig(),
		TLSListen:       "127.0.0.1:0",
		AllowSelfSigned: false, // Default production setting
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = srv.Start(context.Background())
	if err == nil {
		t.Fatal("expected server to refuse silent self-signed TLS cert generation when AllowSelfSigned=false")
	}
}

func TestTypedNetErrorClassification(t *testing.T) {
	if desync.ClassifyNetError(context.DeadlineExceeded) != desync.ErrKindTimeout {
		t.Fatal("expected DeadlineExceeded -> ErrKindTimeout")
	}
	if desync.ClassifyNetError(io.EOF) != desync.ErrKindReset {
		t.Fatal("expected io.EOF -> ErrKindReset")
	}
	if desync.ClassifyNetError(&net.OpError{Op: "read", Err: syscall.ECONNRESET}) != desync.ErrKindReset {
		t.Fatal("expected ECONNRESET -> ErrKindReset")
	}
	if desync.ClassifyNetError(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}) != desync.ErrKindRefused {
		t.Fatal("expected ECONNREFUSED -> ErrKindRefused")
	}
}
