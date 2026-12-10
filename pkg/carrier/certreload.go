package carrier

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"time"
)

// CertReloader serves a TLS certificate from disk and transparently picks up renewed
// certificates (e.g. Let's Encrypt / certbot rotating the files under /etc/letsencrypt/live)
// without restarting the server. Files are re-checked at most once per CheckEvery on the
// TLS handshake path; a broken or half-written renewal keeps the previous certificate.
type CertReloader struct {
	CertFile   string
	KeyFile    string
	CheckEvery time.Duration
	Logf       func(format string, args ...any)

	mu        sync.RWMutex
	cert      *tls.Certificate
	certMod   time.Time
	keyMod    time.Time
	checkMu   sync.Mutex
	lastCheck time.Time
}

// NewCertReloader loads the initial certificate and fails fast if it is unusable.
func NewCertReloader(certFile, keyFile string, logf func(string, ...any)) (*CertReloader, error) {
	r := &CertReloader{CertFile: certFile, KeyFile: keyFile, CheckEvery: 30 * time.Second, Logf: logf}
	cm, km, err := r.stat()
	if err != nil {
		return nil, err
	}
	cert, err := loadCertWithLeaf(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r.cert, r.certMod, r.keyMod, r.lastCheck = cert, cm, km, time.Now()
	return r, nil
}

func loadCertWithLeaf(certFile, keyFile string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if len(cert.Certificate) > 0 && cert.Leaf == nil {
		if leaf, pErr := x509.ParseCertificate(cert.Certificate[0]); pErr == nil {
			cert.Leaf = leaf
		}
	}
	return &cert, nil
}

func (r *CertReloader) stat() (certMod, keyMod time.Time, err error) {
	ci, err := os.Stat(r.CertFile)
	if err != nil {
		return certMod, keyMod, fmt.Errorf("stat tls cert: %w", err)
	}
	ki, err := os.Stat(r.KeyFile)
	if err != nil {
		return certMod, keyMod, fmt.Errorf("stat tls key: %w", err)
	}
	return ci.ModTime(), ki.ModTime(), nil
}

func (r *CertReloader) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

// MaybeReload re-reads the certificate if either file changed since the last successful load.
// It never blocks TLS handshakes: concurrent callers skip the check while one is in progress.
func (r *CertReloader) MaybeReload(now time.Time) {
	if !r.checkMu.TryLock() {
		return
	}
	defer r.checkMu.Unlock()
	if now.Sub(r.lastCheck) < r.CheckEvery {
		return
	}
	r.lastCheck = now

	cm, km, err := r.stat()
	if err != nil {
		r.logf("[mirage-server] cert reload: %v (keeping current certificate)", err)
		return
	}
	r.mu.RLock()
	unchanged := cm.Equal(r.certMod) && km.Equal(r.keyMod)
	r.mu.RUnlock()
	if unchanged {
		return
	}
	cert, err := loadCertWithLeaf(r.CertFile, r.KeyFile)
	if err != nil {
		r.logf("[mirage-server] cert reload failed: %v (keeping current certificate)", err)
		return
	}
	r.mu.Lock()
	r.cert, r.certMod, r.keyMod = cert, cm, km
	r.mu.Unlock()
	if cert.Leaf != nil {
		r.logf("[mirage-server] TLS certificate reloaded (CN=%s, notAfter=%s)", cert.Leaf.Subject.CommonName, cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	} else {
		r.logf("[mirage-server] TLS certificate reloaded")
	}
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.MaybeReload(time.Now())
	return r.Current(), nil
}

// Current returns the certificate currently being served.
func (r *CertReloader) Current() *tls.Certificate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert
}

// UseCertReloader switches a carrier TLS config from a static certificate to hot-reloading.
func UseCertReloader(cfg *tls.Config, r *CertReloader) {
	if cfg == nil || r == nil {
		return
	}
	cfg.Certificates = nil
	cfg.GetCertificate = r.GetCertificate
}
