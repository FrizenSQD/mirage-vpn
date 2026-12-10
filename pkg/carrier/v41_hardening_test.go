package carrier

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
)

func writeTestCertPair(t *testing.T, dir, cn string, serial int64, mod time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(certPath, mod, mod)
	_ = os.Chtimes(keyPath, mod, mod)
	return certPath, keyPath
}

func TestCertReloaderPicksUpRenewalAndSurvivesBrokenWrite(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-time.Hour)
	certPath, keyPath := writeTestCertPair(t, dir, "example.test", 1, base)

	var logs []string
	r, err := NewCertReloader(certPath, keyPath, func(f string, a ...any) { logs = append(logs, f) })
	if err != nil {
		t.Fatal(err)
	}
	r.CheckEvery = 0
	cfg := &tls.Config{Certificates: []tls.Certificate{*r.Current()}}
	UseCertReloader(cfg, r)
	if cfg.Certificates != nil || cfg.GetCertificate == nil {
		t.Fatal("UseCertReloader must switch the config to GetCertificate")
	}
	got, _ := cfg.GetCertificate(nil)
	if got.Leaf.SerialNumber.Int64() != 1 {
		t.Fatalf("initial serial=%v", got.Leaf.SerialNumber)
	}

	// certbot renewal: new files with a newer mtime -> must be served without restart.
	writeTestCertPair(t, dir, "example.test", 2, base.Add(30*time.Minute))
	got, _ = cfg.GetCertificate(nil)
	if got.Leaf.SerialNumber.Int64() != 2 {
		t.Fatalf("renewed certificate not picked up: serial=%v", got.Leaf.SerialNumber)
	}

	// Half-written / corrupt renewal must keep serving the previous valid certificate.
	if err := os.WriteFile(certPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(certPath, base.Add(40*time.Minute), base.Add(40*time.Minute))
	got, _ = cfg.GetCertificate(nil)
	if got == nil || got.Leaf.SerialNumber.Int64() != 2 {
		t.Fatal("corrupt renewal must not replace the working certificate")
	}
	if len(logs) < 2 {
		t.Fatalf("expected reload + failure logs, got %v", logs)
	}
}

func TestServerBannerMirrorsRealNginxAndBlocksHeaderInjection(t *testing.T) {
	defer SetServerBanner("")
	SetServerBanner("nginx/1.18.0 (Ubuntu)\r\nX-Evil: 1")
	if b := ServerBanner(); strings.ContainsAny(b, "\r\n") {
		t.Fatalf("banner allows header injection: %q", b)
	}
	SetServerBanner("nginx/1.18.0 (Ubuntu)")
	page := nginxErrorPage("404 Not Found")
	if !strings.Contains(page, "<center>nginx/1.18.0 (Ubuntu)</center>") || strings.Contains(page, "1.26.2") {
		t.Fatalf("error page footer does not mirror banner: %q", page)
	}
	SetServerBanner("")
	if ServerBanner() != "nginx" {
		t.Fatalf("default banner must be plain nginx (server_tokens off), got %q", ServerBanner())
	}
}

func TestUDPCIDsAreSessionSecretAndWindowAdvances(t *testing.T) {
	newKeys := func() *mcrypto.SessionKeys {
		k := &mcrypto.SessionKeys{HeaderKey: make([]byte, 32), C2SKey: make([]byte, 32)}
		_, _ = rand.Read(k.HeaderKey)
		_, _ = rand.Read(k.C2SKey)
		return k
	}
	rkA, rkB := udpRouteKey(newKeys()), udpRouteKey(newKeys())
	if udpCID(rkA, 0) == udpCID(rkB, 0) {
		t.Fatal("CIDs of two sessions must differ")
	}
	if udpCID(rkA, 0) == udpCID(rkA, 1) {
		t.Fatal("CID must rotate between epochs")
	}

	s := NewUDPCPSServer(nil)
	st := &udpCIDState{routeKey: rkA}
	s.registerCIDsLocked(st, 0, udpCIDAhead)
	if len(s.cids) != udpCIDAhead {
		t.Fatalf("expected %d registered CIDs, got %d", udpCIDAhead, len(s.cids))
	}
	if _, ok := s.cids[udpCID(rkA, udpCIDAhead)]; ok {
		t.Fatal("epoch beyond the window must not be registered")
	}
	// Valid packet at epoch 40 -> window slides to [32, 104).
	s.registerCIDsLocked(st, 40-udpCIDBehind, 40+udpCIDAhead)
	if st.lo != 32 || st.hi != 104 || len(s.cids) != 104-32 {
		t.Fatalf("window lo=%d hi=%d size=%d", st.lo, st.hi, len(s.cids))
	}
	if _, ok := s.cids[udpCID(rkA, 10)]; ok {
		t.Fatal("stale epochs must be dropped")
	}
	s.dropCIDs(st)
	if len(s.cids) != 0 {
		t.Fatalf("dropCIDs left %d entries", len(s.cids))
	}
}
