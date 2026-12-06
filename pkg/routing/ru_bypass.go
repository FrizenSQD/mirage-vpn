package routing

import (
	"net"
	"net/netip"
	"strings"
)

// ruSuffixes covers Russian/CIS TLDs and major Russian banks, marketplaces,
// government portals and domestic platforms that detect/report VPN exit IPs.
var ruSuffixes = []string{
	".ru",
	".su",
	".рф",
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
	"ozone.ru",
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
	"mail.com",
}

// ShouldBypassDirect reports whether target ("host:port" or "host") should be dialed directly
// instead of routed through the VPN tunnel (LAN/private IPs + Russian domestic services).
func ShouldBypassDirect(target string) bool {
	host := strings.TrimSpace(target)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[] .")
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast()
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
