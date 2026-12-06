package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

var (
	ErrTargetBlockedSSRF = errors.New("mirage/proxy: destination IP blocked by SSRF policy")
	cgnatPrefix          = netip.MustParsePrefix("100.64.0.0/10")
)

// DialPolicy enforces strict egress SSRF protection on the MIRAGE server, preventing any VPN client
// from probing localhost (127.0.0.1/::1), cloud metadata (169.254.169.254), or private RFC1918/ULA networks.
// Resolves DNS first and dials the validated IP directly to defeat DNS rebinding (TOCTOU) attacks.
type DialPolicy struct {
	AllowPrivateAndLoopback bool // MUST be false in production; set true ONLY for local loopback test suites.
	DialTimeout             time.Duration
}

func DefaultDialPolicy() DialPolicy {
	return DialPolicy{
		AllowPrivateAndLoopback: false,
		DialTimeout:             8 * time.Second,
	}
}

func IsRestrictedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() ||
		cgnatPrefix.Contains(addr) {
		return true
	}
	return false
}

// ResolveAndValidate resolves host:port and verifies EVERY candidate IP against the SSRF filter.
func (dp DialPolicy) ResolveAndValidate(ctx context.Context, target string) (validatedIP string, port int, err error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, fmt.Errorf("invalid target %q: %w", target, err)
	}
	port, err = strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}

	// Literal IP fast path.
	if addr, pErr := netip.ParseAddr(host); pErr == nil {
		if !dp.AllowPrivateAndLoopback && IsRestrictedIP(addr) {
			return "", 0, fmt.Errorf("%w: %s", ErrTargetBlockedSSRF, addr)
		}
		return addr.Unmap().String(), port, nil
	}

	// DNS resolution with strict per-IP check (prevents DNS rebinding to 127.0.0.1 / 169.254.169.254).
	resCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(resCtx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", 0, fmt.Errorf("resolve %q failed: %w", host, err)
	}
	for _, ip := range ips {
		if !dp.AllowPrivateAndLoopback && IsRestrictedIP(ip) {
			return "", 0, fmt.Errorf("%w: %s resolved to %s", ErrTargetBlockedSSRF, host, ip)
		}
	}
	return ips[0].Unmap().String(), port, nil
}

// DialContext connects directly to the validated IP (preventing DNS rebinding between check and dial).
func (dp DialPolicy) DialContext(ctx context.Context, network, target string) (net.Conn, error) {
	ip, port, err := dp.ResolveAndValidate(ctx, target)
	if err != nil {
		return nil, err
	}
	timeout := dp.DialTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, network, net.JoinHostPort(ip, strconv.Itoa(port)))
}
