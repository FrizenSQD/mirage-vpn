package carrier

import (
	"strings"
	"sync/atomic"
)

// serverBanner is the HTTP Server header / error-page footer shown to unauthenticated probes.
// It should mirror the real web server on the same IP (e.g. "nginx" with server_tokens off,
// or "nginx/1.18.0 (Ubuntu)"), otherwise a scanner sees two different nginx versions on one host.
var serverBanner atomic.Value

func init() { serverBanner.Store("nginx") }

// SetServerBanner configures the banner; CR/LF are stripped to prevent header injection.
func SetServerBanner(b string) {
	b = strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(b))
	if b == "" {
		b = "nginx"
	}
	serverBanner.Store(b)
}

// ServerBanner returns the configured banner.
func ServerBanner() string { return serverBanner.Load().(string) }

// nginxErrorPage renders nginx's stock error page with the configured footer.
func nginxErrorPage(title string) string {
	return "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + title +
		"</h1></center>\r\n<hr><center>" + ServerBanner() + "</center>\r\n</body>\r\n</html>\r\n"
}
