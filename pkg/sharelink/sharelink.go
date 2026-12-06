package sharelink

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/mirage-vpn/mirage/pkg/proxy"
)

const PrefixV1 = "mirage://v1/"

type linkPayload struct {
	Name   string             `json:"n,omitempty"`
	Config proxy.ClientConfig `json:"c"`
}

// Encode packs a ClientConfig and human-readable profile name into a compact,
// single-message shareable link: mirage://v1/<base64url(gzip(json))>#<name>.
func Encode(cfg proxy.ClientConfig, name string) (string, error) {
	if strings.TrimSpace(cfg.ServerAddr) == "" && len(cfg.Relays) == 0 {
		return "", errors.New("mirage/sharelink: server_addr or relays is required")
	}
	if cfg.X25519Pub == "" || cfg.MLKEMPub == "" {
		return "", errors.New("mirage/sharelink: x25519_pub and mlkem_pub are required")
	}
	hasUser := cfg.UserIDHex != "" && cfg.UserSecret != ""
	if !hasUser && cfg.PSK == "" {
		return "", errors.New("mirage/sharelink: either (user_id_hex + user_secret) or psk is required")
	}
	// v4 Zero-Shared-PSK hygiene: strip group PSK from share links when per-user credentials exist!
	if hasUser {
		cfg.PSK = ""
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "MIRAGE-" + cfg.ServerAddr
	}
	rawJSON, err := json.Marshal(linkPayload{Name: name, Config: cfg})
	if err != nil {
		return "", err
	}
	var gzBuf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := gz.Write(rawJSON); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(gzBuf.Bytes())
	return PrefixV1 + encoded + "#" + url.PathEscape(name), nil
}

// Decode accepts either a mirage://v1/... link OR a raw ClientConfig JSON document.
func Decode(input string) (cfg proxy.ClientConfig, name string, err error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return cfg, "", errors.New("mirage/sharelink: empty input")
	}

	// Allow pasting raw client.json directly as a convenience.
	if strings.HasPrefix(s, "{") {
		if err := json.Unmarshal([]byte(s), &cfg); err != nil {
			return cfg, "", fmt.Errorf("mirage/sharelink: invalid json config: %w", err)
		}
		if err := validateConfig(cfg); err != nil {
			return cfg, "", err
		}
		return cfg, "MIRAGE-" + cfg.ServerAddr, nil
	}

	if !strings.HasPrefix(s, PrefixV1) {
		return cfg, "", fmt.Errorf("mirage/sharelink: link must start with %s", PrefixV1)
	}
	body := strings.TrimPrefix(s, PrefixV1)
	var fragName string
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		fragRaw := body[idx+1:]
		body = body[:idx]
		if unesc, uErr := url.PathUnescape(fragRaw); uErr == nil {
			fragName = strings.TrimSpace(unesc)
		} else {
			fragName = strings.TrimSpace(fragRaw)
		}
	}
	// Strip whitespace/newlines that messaging apps sometimes insert into long links.
	body = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, body)

	compressed, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return cfg, "", fmt.Errorf("mirage/sharelink: invalid base64url payload: %w", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return cfg, "", fmt.Errorf("mirage/sharelink: invalid gzip stream: %w", err)
	}
	defer gr.Close()

	rawJSON, err := io.ReadAll(io.LimitReader(gr, 65536))
	if err != nil {
		return cfg, "", fmt.Errorf("mirage/sharelink: decompress failed: %w", err)
	}
	var lp linkPayload
	if err := json.Unmarshal(rawJSON, &lp); err != nil {
		return cfg, "", fmt.Errorf("mirage/sharelink: parse payload: %w", err)
	}
	if err := validateConfig(lp.Config); err != nil {
		return cfg, "", err
	}
	name = lp.Name
	if name == "" {
		name = fragName
	}
	if name == "" {
		name = "MIRAGE-" + lp.Config.ServerAddr
	}
	return lp.Config, name, nil
}

func validateConfig(cfg proxy.ClientConfig) error {
	if strings.TrimSpace(cfg.ServerAddr) == "" && len(cfg.Relays) == 0 {
		return errors.New("mirage/sharelink: missing server_addr")
	}
	if cfg.X25519Pub == "" || cfg.MLKEMPub == "" {
		return errors.New("mirage/sharelink: missing server public keys")
	}
	hasUser := cfg.UserIDHex != "" && cfg.UserSecret != ""
	if !hasUser && cfg.PSK == "" {
		return errors.New("mirage/sharelink: missing authentication credentials (user_secret or psk)")
	}
	return nil
}
