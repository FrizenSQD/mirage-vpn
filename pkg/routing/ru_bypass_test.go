package routing

import "testing"

func TestShouldBypassDirectRUBanksMarketplacesAndForeignTunnel(t *testing.T) {
	directCases := []string{
		"gosuslugi.ru:443",
		"online.sberbank.ru:443",
		"www.tbank.ru:443",
		"ozon.ru:443",
		"www.wildberries.ru:443",
		"vk.com:443",
		"api.vk.com:443",
		"yandex.ru:443",
		"lenta.com:443",
		"vkusvill.ru:443",
		"192.168.1.1:80",
		"10.0.0.5:443",
	}
	for _, c := range directCases {
		if !ShouldBypassDirect(c) {
			t.Fatalf("expected %q to bypass VPN directly", c)
		}
	}

	vpnCases := []string{
		"youtube.com:443",
		"www.google.com:443",
		"instagram.com:443",
		"ipinfo.io:443",
		"github.com:443",
		"x.com:443",
		"openai.com:443",
		"1.1.1.1:443",
	}
	for _, c := range vpnCases {
		if ShouldBypassDirect(c) {
			t.Fatalf("expected foreign target %q to go through VPN, not direct!", c)
		}
	}
}

func TestBypassRequiresAValidHostnameAndLabelBoundary(t *testing.T) {
	for _, target := range []string{
		"example.COM.:443", "example.invalid:443", "192.0.2.1:443",
		"[localhost]:443", "..localhost", "localhost..", "localhost.invalid",
	} {
		if ShouldBypassDirect(target) {
			t.Errorf("invalid or unlisted target %q bypassed VPN", target)
		}
	}
	if !ShouldBypassDirect("LOCALHOST.:443") {
		t.Error("valid absolute loopback name should remain direct")
	}
}
