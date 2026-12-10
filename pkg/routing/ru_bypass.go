package routing

import (
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

// ruSuffixes covers Russian/CIS TLDs and major Russian banks, marketplaces,
// government portals and domestic platforms that detect/report VPN exit IPs.
var ruSuffixes = []string{
	".ru",
	".su",
	".xn--p1ai",
	".by",
	"vk.com",
	"vk.me",
	"vkuservideo.net",
	"vk-cdn.net",
	"userapi.com",
	"yandex.com",
	"yandex.net",
	"yastatic.net",
	"ozon.com",
	"wildberries.com",
	"wbstatic.net",
	"sberbank.com",
	"tinkoff.com",
	"tbank.com",
	"alfabank.com",
	"vtb.com",
	"lenta.com",
	"vkusvill.com",
	"2gis.com",
	"avito.st",
	"kinopoisk.com",
}

// ShouldBypassDirect reports whether target ("host:port" or "host") should be dialed directly
// instead of routed through the VPN tunnel (LAN/private IPs + Russian domestic services).
func ShouldBypassDirect(target string) bool {
	host := strings.TrimSpace(target)
	if h, _, err := net.SplitHostPort(host); err == nil {
		// SplitHostPort strips brackets even from bracketed DNS labels.
		if strings.HasPrefix(host, "[") {
			addr, err := netip.ParseAddr(h)
			if err != nil || !addr.Is6() {
				return false
			}
		}
		host = h
	}
	if inner, ok := strings.CutPrefix(host, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		if !ok {
			return false
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() {
			return false
		}
		host = inner
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast()
	}
	host, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.HasPrefix(host, ".") || strings.Contains(host, "..") || strings.HasSuffix(host, ".") {
		return false
	}
	if host == "localhost" {
		return true
	}
	for _, suf := range ruSuffixes {
		if strings.HasPrefix(suf, ".") {
			if strings.HasSuffix(host, suf) {
				return true
			}
		} else {
			if host == suf || strings.HasSuffix(host, "."+suf) {
				return true
			}
		}
	}
	return false
}
