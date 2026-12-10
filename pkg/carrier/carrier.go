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
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/session"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

const (
	DefaultSessionIdleTimeout = 5 * time.Minute
	DefaultMaxSessions        = 4096
)

// ErrSessionExpired is returned when the server authenticates the client's knock token
// but signals {"status":"reauth"} because the SessionID expired (idle TTL, server restart,
// or failover to an independent backup server). Clients automatically re-handshake upon seeing this!
var ErrSessionExpired = errors.New("mirage/carrier: server signaled session reauth required")

// SessionStore is the server-side registry mapping 128-bit SessionIDs to active SCL sessions.
// Includes automatic TTL idle eviction and MaxSessions LRU cap to prevent unbounded memory growth.
type SessionStore struct {
	mu                   sync.RWMutex
	Identity             *mcrypto.ServerIdentity
	Users                *mcrypto.UserRegistry // Optional multi-user registry with per-user revocation
	ReplayCache          *mcrypto.ReplayCache
	DefaultPolicy        shaper.MorphPolicy
	IdleTimeout          time.Duration
	MaxSessions          int
	byID                 map[[mcrypto.SessionIDSize]byte]*session.Session
	sessionUser          map[[mcrypto.SessionIDSize]byte][mcrypto.UserIDSize]byte
	OnNewSession         func(s *session.Session)
	OnNewSessionWithMeta func(s *session.Session, clientMeta []byte, reporterID string, authenticatedUser bool)

	evictedCount atomic.Uint64
	stopOnce     sync.Once
	stopCh       chan struct{}
}

func NewSessionStore(id *mcrypto.ServerIdentity, defaultPolicy shaper.MorphPolicy, onNew func(*session.Session)) *SessionStore {
	return NewSessionStoreWithLimits(id, defaultPolicy, DefaultSessionIdleTimeout, DefaultMaxSessions, onNew)
}

func NewSessionStoreWithLimits(
	id *mcrypto.ServerIdentity,
	defaultPolicy shaper.MorphPolicy,
	idleTimeout time.Duration,
	maxSessions int,
	onNew func(*session.Session),
) *SessionStore {
	if idleTimeout <= 0 {
		idleTimeout = DefaultSessionIdleTimeout
	}
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	st := &SessionStore{
		Identity:      id,
		Users:         mcrypto.NewUserRegistry(),
		ReplayCache:   mcrypto.NewReplayCache(),
		DefaultPolicy: defaultPolicy,
		IdleTimeout:   idleTimeout,
		MaxSessions:   maxSessions,
		byID:          make(map[[mcrypto.SessionIDSize]byte]*session.Session),
		sessionUser:   make(map[[mcrypto.SessionIDSize]byte][mcrypto.UserIDSize]byte),
		OnNewSession:  onNew,
		stopCh:        make(chan struct{}),
	}
	go st.reaperLoop()
	return st
}

// AuthVerdict captures the complete result of stealth token verification on the server.
type AuthVerdict struct {
	Allowed  bool
	IsReplay bool
	Revoked  bool
	HasUser  bool
	UserID   [mcrypto.UserIDSize]byte
	AuthKey  []byte // Per-user UserSecret in multi-user mode (Zero-Shared-PSK!), or group PSK in single-user mode
}

// VerifyStealthAccess enforces strict access control:
//   - When multi-user mode is enabled (Users != nil && Users.Count() > 0), 32-byte group PSK tokens are
//     STRICTLY REJECTED! Only valid, non-revoked 56-byte Zero-Shared-PSK SealedUserTokens are accepted,
//     returning the user's isolated personal Secret as AuthKey (eliminating cross-user linkability!).
//   - In single-user mode (no Users configured), 32-byte group PSK tokens are accepted.
func (st *SessionStore) VerifyStealthAccess(carrierTag string, token []byte, now time.Time) AuthVerdict {
	if st.Users != nil && st.Users.Count() > 0 {
		if len(token) != mcrypto.SealedUserTokenSize {
			return AuthVerdict{}
		}
		uid, userSec, ok, replay, rev := mcrypto.VerifySealedUserTokenDetailed(st.Identity.X25519Priv, st.Users, carrierTag, token, now, st.ReplayCache)
		return AuthVerdict{
			Allowed:  ok,
			IsReplay: replay,
			Revoked:  rev,
			HasUser:  true,
			UserID:   uid,
			AuthKey:  userSec,
		}
	}
	if len(token) == mcrypto.StealthTokenSize {
		ok, replay := mcrypto.VerifyStealthTokenDetailed(st.Identity.PSK, carrierTag, token, now, st.ReplayCache)
		return AuthVerdict{
			Allowed:  ok,
			IsReplay: replay,
			AuthKey:  st.Identity.PSK,
		}
	}
	return AuthVerdict{}
}

// PutForUser stores a session, binds it to the authenticated UserID, and notifies server hooks.
// authenticatedUser=true ONLY in multi-user mode (preventing single-user reconnect quorum bypass!).
func (st *SessionStore) PutForUser(s *session.Session, uid [mcrypto.UserIDSize]byte, hasUser bool, clientMeta []byte) bool {
	if !st.put(s, uid, hasUser) {
		return false
	}
	if st.OnNewSessionWithMeta != nil {
		reporterID := ""
		if hasUser {
			reporterID = fmt.Sprintf("uid:%x", uid[:])
		}
		go st.OnNewSessionWithMeta(s, clientMeta, reporterID, hasUser)
	}
	return true
}

// sessionForAccess obtains the session and its ownership in one transaction.
// A successful lookup cannot combine a stale session pointer with a new owner.
func (st *SessionStore) sessionForAccess(sid [mcrypto.SessionIDSize]byte, auth AuthVerdict) (*session.Session, bool) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	sess := st.byID[sid]
	owner, hasOwner := st.sessionUser[sid]
	denied := !auth.Allowed || (sess != nil && (hasOwner != auth.HasUser || (hasOwner && owner != auth.UserID)))
	if denied {
		return nil, true
	}
	return sess, false
}

// OwnsSession verifies the authenticated owner of an existing session.
func (st *SessionStore) OwnsSession(sid [mcrypto.SessionIDSize]byte, auth AuthVerdict) bool {
	sess, denied := st.sessionForAccess(sid, auth)
	return sess != nil && !denied
}

// RevokeUser revokes the user in UserRegistry and immediately terminates all their active sessions.
func (st *SessionStore) RevokeUser(uid [mcrypto.UserIDSize]byte) int {
	if st.Users != nil {
		_ = st.Users.Revoke(uid)
	}
	var killed []*session.Session
	st.mu.Lock()
	for sid, owner := range st.sessionUser {
		if owner == uid {
			if s, ok := st.byID[sid]; ok {
				killed = append(killed, s)
				delete(st.byID, sid)
			}
			delete(st.sessionUser, sid)
		}
	}
	st.mu.Unlock()
	for _, s := range killed {
		_ = s.Close()
	}
	return len(killed)
}

// BroadcastMigrateHint pushes a ProbeSentinel early-warning migration notice to all active sessions.
func (st *SessionStore) BroadcastMigrateHint(hintJSON []byte) int {
	st.mu.RLock()
	active := make([]*session.Session, 0, len(st.byID))
	for _, s := range st.byID {
		active = append(active, s)
	}
	st.mu.RUnlock()
	pushed := 0
	for _, s := range active {
		if err := s.PushMigrateHint(hintJSON); err == nil {
			pushed++
		}
	}
	return pushed
}

func (st *SessionStore) reaperLoop() {
	interval := st.IdleTimeout / 4
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-st.stopCh:
			return
		case now := <-ticker.C:
			st.EvictExpired(now)
		}
	}
}

// EvictExpired closes and removes all sessions idle longer than IdleTimeout.
func (st *SessionStore) EvictExpired(now time.Time) int {
	var expired []*session.Session
	st.mu.Lock()
	for id, s := range st.byID {
		if now.Sub(s.LastActivity()) > st.IdleTimeout {
			expired = append(expired, s)
			delete(st.byID, id)
			delete(st.sessionUser, id)
		}
	}
	st.mu.Unlock()
	for _, s := range expired {
		_ = s.Close()
		st.evictedCount.Add(1)
	}
	return len(expired)
}

func (st *SessionStore) Count() int {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return len(st.byID)
}

func (st *SessionStore) EvictedTotal() uint64 {
	return st.evictedCount.Load()
}

func (st *SessionStore) Get(sid [mcrypto.SessionIDSize]byte) *session.Session {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.byID[sid]
}

func (st *SessionStore) Put(s *session.Session) {
	st.put(s, [mcrypto.UserIDSize]byte{}, false)
}

func (st *SessionStore) put(s *session.Session, uid [mcrypto.UserIDSize]byte, hasUser bool) bool {
	s.SetOnSessionClose(func() { st.deleteIfCurrent(s) })

	var victim *session.Session
	st.mu.Lock()
	select {
	case <-st.stopCh:
		st.mu.Unlock()
		_ = s.Close()
		return false
	default:
	}
	if current := st.byID[s.ID]; current != nil {
		st.mu.Unlock()
		if current != s {
			_ = s.Close()
		}
		return false
	}
	if hasUser {
		if st.Users == nil {
			st.mu.Unlock()
			_ = s.Close()
			return false
		}
		rec, ok := st.Users.Get(uid)
		if !ok || rec.Revoked {
			st.mu.Unlock()
			_ = s.Close()
			return false
		}
	}
	if len(st.byID) >= st.MaxSessions {
		// Evict least-recently-active session to enforce strict memory ceiling.
		var oldestID [mcrypto.SessionIDSize]byte
		var oldestTime time.Time
		first := true
		for id, cur := range st.byID {
			la := cur.LastActivity()
			if first || la.Before(oldestTime) {
				first = false
				oldestTime = la
				oldestID = id
				victim = cur
			}
		}
		if !first {
			delete(st.byID, oldestID)
			delete(st.sessionUser, oldestID)
		}
	}
	if hasUser {
		st.sessionUser[s.ID] = uid
	}
	st.byID[s.ID] = s
	st.mu.Unlock()

	if victim != nil {
		_ = victim.Close()
		st.evictedCount.Add(1)
	}
	if st.OnNewSession != nil {
		go st.OnNewSession(s)
	}
	return true
}

func (st *SessionStore) deleteIfCurrent(s *session.Session) {
	st.mu.Lock()
	if st.byID[s.ID] == s {
		delete(st.byID, s.ID)
		delete(st.sessionUser, s.ID)
	}
	st.mu.Unlock()
	_ = s.Close()
}

func (st *SessionStore) Delete(sid [mcrypto.SessionIDSize]byte) {
	st.mu.Lock()
	s, ok := st.byID[sid]
	if ok {
		delete(st.byID, sid)
		delete(st.sessionUser, sid)
	}
	st.mu.Unlock()
	if ok && s != nil {
		_ = s.Close()
	}
}

func (st *SessionStore) CloseAll() {
	st.stopOnce.Do(func() {
		close(st.stopCh)
	})
	st.mu.Lock()
	all := make([]*session.Session, 0, len(st.byID))
	for id, s := range st.byID {
		all = append(all, s)
		delete(st.byID, id)
	}
	clear(st.sessionUser)
	st.mu.Unlock()
	for _, s := range all {
		_ = s.Close()
	}
}

// MaskSessionID obfuscates SessionID with a one-time mask derived from (PSK || StealthToken),
// ensuring zero cross-carrier correlation in HTTP cookies.
func MaskSessionID(psk []byte, token []byte, sid [mcrypto.SessionIDSize]byte) [mcrypto.SessionIDSize]byte {
	h := sha3.New256()
	h.Write([]byte("mirage-v2-sid-mask|"))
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

// SilentMirror handles unauthorized or active-probing TCP connections with strict RFC/nginx parity:
//  1. When decoyAddr is configured (strongly recommended for production), it transparently proxies the
//     exact raw TCP stream (including already-read bytes) to a real nginx/caddy/upstream server.
//  2. When decoyAddr is empty (built-in fallback), it strictly emulates real nginx HTTP status codes:
//     - Malformed HTTP / raw binary garbage -> 400 Bad Request (NEVER 200 OK!)
//     - GET / or GET /index.html -> 200 OK static HTML
//     - POST/PUT/DELETE -> 405 Not Allowed (identical whether Cookie is forged or absent -> zero oracle!)
//     - Any unknown GET/HEAD path -> 404 Not Found
func SilentMirror(clientConn net.Conn, alreadyRead []byte, parsedReq *http.Request, decoyAddr string) {
	defer clientConn.Close()
	if decoyAddr != "" {
		upstream, err := net.DialTimeout("tcp", decoyAddr, 4*time.Second)
		if err == nil {
			defer upstream.Close()
			_ = upstream.SetDeadline(time.Now().Add(20 * time.Second))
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

	// Built-in RFC/nginx-accurate fallback (distinct 400 / 404 / 405 / 200 responses).
	dateHdr := time.Now().UTC().Format(http.TimeFormat)
	var statusLine, body string
	switch {
	case parsedReq == nil:
		// Raw garbage / malformed HTTP request -> genuine nginx 400 Bad Request!
		statusLine = "HTTP/1.1 400 Bad Request"
		body = nginxErrorPage("400 Bad Request")
	case parsedReq.Method != http.MethodGet && parsedReq.Method != http.MethodHead:
		// Static nginx rejects POST/PUT/etc. identically regardless of cookies -> eliminates forged-cookie oracle!
		statusLine = "HTTP/1.1 405 Not Allowed"
		body = nginxErrorPage("405 Not Allowed")
	case parsedReq.URL != nil && (parsedReq.URL.Path == "/" || parsedReq.URL.Path == "/index.html"):
		statusLine = "HTTP/1.1 200 OK"
		body = "<!DOCTYPE html>\n<html>\n<head><title>Welcome to nginx!</title></head>\n<body>\n<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed and working.</p>\n</body>\n</html>\n"
	default:
		statusLine = "HTTP/1.1 404 Not Found"
		body = nginxErrorPage("404 Not Found")
	}

	resp := fmt.Sprintf(
		"%s\r\nServer: %s\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		statusLine, ServerBanner(), dateHdr, len(body),
	)
	_, _ = clientConn.Write([]byte(resp))
	if parsedReq == nil || parsedReq.Method != http.MethodHead {
		_, _ = clientConn.Write([]byte(body))
	}
}

// GenerateSelfSignedCert creates an ephemeral ECDSA P-256 certificate ONLY for dev/local testing.
// Production deployments MUST supply a genuine CA-issued certificate (e.g., Let's Encrypt) or run behind nginx/Caddy.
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
