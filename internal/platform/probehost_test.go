package platform

import "testing"

func TestProbeHost(t *testing.T) {
	for _, c := range []struct{ surface, subject, want string }{
		{"cert", "api.example.com, www.api.example.com", "api.example.com"},
		{"cert", "*.example.com, example.com", "example.com"},
		{"cert", "CN=shop.example.org", "shop.example.org"},
		{"tls", "http > server api.example.com ssl_ecdh_curve", "api.example.com"},
		{"tls", "http > server _ ssl_ecdh_curve", ""},
		{"tls", "aws_lb_listener.https", ""},
		{"tls", "CurvePreferences", ""},
		{"tls", "server nginx.conf", ""},
		{"tls", "server db.internal", ""},
		{"ssh", "sshd_config KexAlgorithms", ""},
	} {
		if got := probeHost(c.surface, c.subject); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.surface, c.subject, got, c.want)
		}
	}
}
