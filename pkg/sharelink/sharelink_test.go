package sharelink

import (
	"strings"
	"testing"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/proxy"
)

func TestShareLinkEncodeDecodeRoundTrip(t *testing.T) {
	id, err := mcrypto.GenerateServerIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := proxy.ClientConfig{
		CarrierMode:        "tls-mimic",
		ServerAddr:         "198.51.100.10:2083",
		DecoyHost:          "cdn.example.net",
		TLSFingerprint:     "chrome",
		AutoProbeThreshold: true,
		Workers:            4,
		PSK:                id.ExportConfig().PSK,
		X25519Pub:          id.ExportConfig().X25519Pub,
		MLKEMPub:           id.ExportConfig().MLKEMPub,
		UserIDHex:          "0102030405060708",
		UserSecret:         "dGVzdC11c2VyLXNlY3JldC0zMi1ieXRlcy0xMjM0NTY=",
	}

	link, err := Encode(cfg, "MIRAGE Example Phone")
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if !strings.HasPrefix(link, PrefixV1) {
		t.Fatalf("unexpected prefix: %s", link[:32])
	}
	t.Logf("Encoded PQ share link length = %d chars", len(link))

	gotCfg, gotName, err := Decode(link)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	if gotName != "MIRAGE Example Phone" || gotCfg.ServerAddr != cfg.ServerAddr || gotCfg.MLKEMPub != cfg.MLKEMPub || gotCfg.UserIDHex != cfg.UserIDHex {
		t.Fatalf("round-trip mismatch: name=%q cfg=%+v", gotName, gotCfg)
	}
}
