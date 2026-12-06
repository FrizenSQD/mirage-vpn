package carrier

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha3"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

// SessionStore is the server-side registry mapping 128-bit SessionIDs to active SCL sessions.
// Because SCL is completely socket-agnostic, ANY carrier (sub16k-http, tls-mimic, udp-cps, split-asym)
// can deliver packets into and drain packets out of the same logical session seamlessly.
type SessionStore struct {
	mu            sync.RWMutex
	Identity      *mcrypto.ServerIdentity
	ReplayCache   *mcrypto.ReplayCache
	DefaultPolicy shaper.MorphPolicy
	byID          map[[mcrypto.SessionIDSize]byte]*session.Session
	OnNewSession  func(s *session.Session)
}

func NewSessionStore(id *mcrypto.ServerIdentity, defaultPolicy shaper.MorphPolicy, onNew func(*session.Session)) *SessionStore {
	return &SessionStore{
		Identity:      id,
		ReplayCache:   mcrypto.NewReplayCache(),
		DefaultPolicy: defaultPolicy,
		byID:          make(map[[mcrypto.SessionIDSize]byte]*session.Session),
		OnNewSession:  onNew,
	}
}

func (st *SessionStore) Get(sid [mcrypto.SessionIDSize]byte) *session.Session {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.byID[sid]
}

func (st *SessionStore) Put(s *session.Session) {
	st.mu.Lock()
	st.byID[s.ID] = s
	st.mu.Unlock()
	if st.OnNewSession != nil {
		go st.OnNewSession(s)
	}
}

func (st *SessionStore) Delete(sid [mcrypto.SessionIDSize]byte) {
	st.mu.Lock()
	if s, ok := st.byID[sid]; ok {
		_ = s.Close()
		delete(st.byID, sid)
	}
	st.mu.Unlock()
}

func (st *SessionStore) CloseAll() {
	st.mu.Lock()
	for id, s := range st.byID {
		_ = s.Close()
		delete(st.byID, id)
	}
	st.mu.Unlock()
}

// MaskSessionID obfuscates SessionID with a one-time mask derived from (PSK || StealthToken),
// ensuring zero cross-carrier correlation between ephemeral Sub-16KB HTTP requests.
func MaskSessionID(psk []byte, token []byte, sid [mcrypto.SessionIDSize]byte) [mcrypto.SessionIDSize]byte {
	h := sha3.New256()
	h.Write([]byte("mirage-v1-sid-mask|"))
	h.Write(psk)
	h.Write(token)
	mask := h.Sum(nil)
	var out [mcrypto.SessionIDSize]byte
	for i := 0; i < mcrypto.SessionIDSize; i++ {
		out[i] = sid[i] ^ mask[i]
	}
	return out
}

// PackBatch length-prefixes multiple encrypted SCL packets into a single carrier body.
func PackBatch(packets [][]byte) []byte {
	total := 0
	for _, p := range packets {
		total += 2 + len(p)
	}
	buf := make([]byte, total)
	off := 0
	for _, p := range packets {
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(p)))
		copy(buf[off+2:], p)
		off += 2 + len(p)
	}
	return buf
}

// UnpackBatch decodes length-prefixed encrypted SCL packets from a carrier body.
func UnpackBatch(buf []byte) ([][]byte, error) {
	var out [][]byte
	off := 0
	for off < len(buf) {
		if len(buf)-off < 2 {
			return nil, errors.New("mirage/carrier: truncated batch length")
		}
		plen := int(binary.BigEndian.Uint16(buf[off : off+2]))
		off += 2
		if len(buf)-off < plen {
			return nil, errors.New("mirage/carrier: truncated batch item")
		}
		item := make([]byte, plen)
		copy(item, buf[off:off+plen])
		off += plen
		out = append(out, item)
	}
	return out, nil
}

// SilentMirror handles unauthorized or active-probing TCP connections transparently:
// if decoyAddr is configured, it relays the exact raw bytes (including already-read prefix) to the real decoy server;
// otherwise it serves an authentic nginx-like HTTP 200 HTML response with realistic headers.
func SilentMirror(clientConn net.Conn, alreadyRead []byte, decoyAddr string) {
	defer clientConn.Close()
	if decoyAddr != "" {
		upstream, err := net.DialTimeout("tcp", decoyAddr, 4*time.Second)
		if err == nil {
			defer upstream.Close()
			if len(alreadyRead) > 0 {
				if _, err := upstream.Write(alreadyRead); err != nil {
					return
				}
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(upstream, clientConn)
				if tc, ok := upstream.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(clientConn, upstream)
				if tc, ok := clientConn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			wg.Wait()
			return
		}
	}

	// Built-in authentic decoy web page when no upstream decoy host is specified.
	body := `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Edge Static CDN</title></head><body><h1>Welcome to Edge Static Portal</h1><p>Service operational.</p></body></html>`
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nServer: nginx/1.26.2\r\nDate: %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: public, max-age=300\r\nConnection: close\r\n\r\n%s",
		time.Now().UTC().Format(time.RFC1123),
		len(body),
		body,
	)
	_, _ = clientConn.Write([]byte(resp))
}

// GenerateSelfSignedCert creates an ephemeral ECDSA P-256 TLS certificate for a given SNI host (useful for testing & self-hosted setups).
func GenerateSelfSignedCert(host string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"Edge Cloud Services"}},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
