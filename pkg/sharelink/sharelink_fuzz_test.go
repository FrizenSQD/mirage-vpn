package sharelink

import (
	"strings"
	"testing"
)

// FuzzDecode ensures arbitrary user-pasted text (QR codes, messengers, clipboard garbage)
// can never panic the link parser or bypass credential validation.
func FuzzDecode(f *testing.F) {
	f.Add("mirage://v1/H4sIAAAAAAAC_6tWKkktLlGyUlAqzs9NVdJRUEouLVayUgCJFSXmpQJ5yfm5BUWpxcVKtQCvHf4hIQAAAA#test")
	f.Add(`{"server_addr":"198.51.100.1:443","x25519_pub":"a","mlkem_pub":"b","psk":"c"}`)
	f.Add("mirage://v1/%%%#%ZZ")
	f.Add("")
	f.Fuzz(func(t *testing.T, input string) {
		cfg, name, err := Decode(input)
		if err != nil {
			return
		}
		if strings.TrimSpace(cfg.ServerAddr) == "" && len(cfg.Relays) == 0 {
			t.Fatalf("accepted config without server: %q", input)
		}
		if cfg.X25519Pub == "" || cfg.MLKEMPub == "" {
			t.Fatalf("accepted config without server keys: %q", input)
		}
		if cfg.PSK == "" && (cfg.UserIDHex == "" || cfg.UserSecret == "") {
			t.Fatalf("accepted config without credentials: %q", input)
		}
		if name == "" {
			t.Fatal("decoded profile must always have a name")
		}
	})
}
