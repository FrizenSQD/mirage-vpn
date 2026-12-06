package proxy

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/sentinel"
)

// startAdminAPI exposes a loopback-ONLY runtime control plane (strictly bound to 127.0.0.1 / ::1)
// protected by a constant-time Bearer token, enabling instant zero-downtime user revocation,
// user provisioning, ProbeSentinel telemetry inspection, and manual FrameMigrateHint broadcast!
func (s *Server) startAdminAPI(ctx context.Context) (net.Listener, error) {
	host, _, err := net.SplitHostPort(s.Config.AdminListen)
	if err != nil {
		return nil, fmt.Errorf("invalid admin_listen %q: %w", s.Config.AdminListen, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return nil, fmt.Errorf("mirage/admin: refusing to bind admin_listen %q on non-loopback address (must be 127.0.0.1 or [::1])", s.Config.AdminListen)
	}
	if len(s.Config.AdminToken) < 16 {
		return nil, errors.New("mirage/admin: admin_token must be at least 16 characters")
	}

	ln, err := net.Listen("tcp", s.Config.AdminListen)
	if err != nil {
		return nil, fmt.Errorf("listen admin %s: %w", s.Config.AdminListen, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/users", s.authAdmin(s.handleAdminListUsers))
	mux.HandleFunc("/v1/users/add", s.authAdmin(s.handleAdminAddUser))
	mux.HandleFunc("/v1/users/revoke", s.authAdmin(s.handleAdminRevokeUser))
	mux.HandleFunc("/v1/sentinel", s.authAdmin(s.handleAdminSentinel))
	mux.HandleFunc("/v1/migrate", s.authAdmin(s.handleAdminManualMigrate))

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	s.Logger.Printf("[mirage-admin] loopback control plane active on %s", ln.Addr())
	return ln, nil
}

func (s *Server) authAdmin(next http.HandlerFunc) http.HandlerFunc {
	expected := "Bearer " + s.Config.AdminToken
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		next(w, r)
	}
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	type userDTO struct {
		IDHex   string `json:"id_hex"`
		Label   string `json:"label"`
		Revoked bool   `json:"revoked"`
	}
	var out []userDTO
	if s.Store.Users != nil {
		for _, u := range s.Store.Users.List() {
			out = append(out, userDTO{
				IDHex:   hex.EncodeToString(u.ID[:]),
				Label:   u.Label,
				Revoked: u.Revoked,
			})
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"users":           out,
		"active_sessions": s.Store.Count(),
	})
}

func (s *Server) handleAdminAddUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
		return
	}
	rec, err := s.Store.Users.AddUser(strings.TrimSpace(req.Label))
	if err != nil {
		http.Error(w, `{"error":"add failed"}`, http.StatusInternalServerError)
		return
	}
	persisted, pErr := s.persistUsers()
	if pErr != nil {
		s.Logger.Printf("[mirage-admin] WARNING: user added in memory but disk persist failed: %v", pErr)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id_hex":    hex.EncodeToString(rec.ID[:]),
		"label":     rec.Label,
		"secret":    base64.StdEncoding.EncodeToString(rec.Secret),
		"persisted": persisted,
	})
}

func (s *Server) handleAdminRevokeUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IDHex string `json:"id_hex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
		return
	}
	raw, err := hex.DecodeString(strings.TrimSpace(req.IDHex))
	if err != nil || len(raw) != mcrypto.UserIDSize {
		http.Error(w, `{"error":"invalid id_hex"}`, http.StatusBadRequest)
		return
	}
	var uid [mcrypto.UserIDSize]byte
	copy(uid[:], raw)
	killed := s.Store.RevokeUser(uid)
	persisted, pErr := s.persistUsers()
	if pErr != nil {
		s.Logger.Printf("[mirage-admin] WARNING: user revoked in memory but disk persist failed: %v", pErr)
	}
	s.Logger.Printf("[mirage-admin] runtime revoked user %x (killed %d active sessions, persisted=%v)", uid, killed, persisted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"revoked_id_hex":  req.IDHex,
		"killed_sessions": killed,
		"persisted":       persisted,
	})
}

// persistUsers atomically writes the current UserRegistry snapshot to UsersFile (or ConfigPath)
// via temp-file + Sync + 0600 + Rename so runtime add/revoke survives server restarts (D5)!
func (s *Server) persistUsers() (bool, error) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	if s.Store.Users == nil {
		return false, nil
	}
	users := s.Store.Users.ExportConfigs()

	if s.Config.UsersFile != "" {
		data, err := json.MarshalIndent(users, "", "  ")
		if err != nil {
			return false, err
		}
		if err := atomicWriteFile0600(s.Config.UsersFile, data); err != nil {
			return false, err
		}
		return true, nil
	}
	if s.Config.ConfigPath != "" {
		cfgCopy := s.Config
		if raw, err := os.ReadFile(s.Config.ConfigPath); err == nil {
			_ = json.Unmarshal(raw, &cfgCopy)
		}
		cfgCopy.Users = users
		data, err := json.MarshalIndent(cfgCopy, "", "  ")
		if err != nil {
			return false, err
		}
		if err := atomicWriteFile0600(s.Config.ConfigPath, data); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

func atomicWriteFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mirage-persist-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, 0600)
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Server) handleAdminSentinel(w http.ResponseWriter, r *http.Request) {
	snap := s.Sentinel.Snapshot()
	_ = json.NewEncoder(w).Encode(snap)
}

func (s *Server) handleAdminManualMigrate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		BackupEndpoints []string `json:"backup_endpoints"`
		BackupDomains   []string `json:"backup_domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
		return
	}
	if len(req.BackupEndpoints) == 0 {
		req.BackupEndpoints = s.Config.BackupEndpoints
	}
	if len(req.BackupDomains) == 0 {
		req.BackupDomains = s.Config.BackupDomains
	}
	hint := sentinel.MigrateHint{
		Reason:          "operator_manual_migrate",
		ThreatLevel:     "operator_manual",
		BackupEndpoints: req.BackupEndpoints,
		BackupDomains:   req.BackupDomains,
		IssuedAtUnix:    time.Now().Unix(),
	}
	raw, _ := hint.Marshal()
	pushed := s.Store.BroadcastMigrateHint(raw)
	s.Logger.Printf("[mirage-admin] manual FrameMigrateHint broadcast to %d active sessions -> %v", pushed, req.BackupEndpoints)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"pushed_sessions":  pushed,
		"backup_endpoints": req.BackupEndpoints,
	})
}
