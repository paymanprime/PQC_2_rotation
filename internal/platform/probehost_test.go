package platform

import (
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/labruns"
)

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

// TestLabFor: with the runs this binary embeds, a change is verified only
// on a server version a run covers, and an unverified one says why.
func TestLabFor(t *testing.T) {
	reg, err := labruns.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	// At the time of the run: freshness is TestLabForRehearsalAndV4's.
	run, _ := reg.For("kex/sshd@1", "openssh 9.6")
	p := &Platform{Labs: reg, Now: func() time.Time { return run.Finished }}
	rs, id, ok := p.labFor("kex/sshd@1", "openssh 9.6")
	if !ok || id == "" || len(rs) != 5 {
		t.Fatalf("sshd on 9.6: %v %s %+v", ok, id, rs)
	}
	for _, r := range rs {
		if !r.Pass || !strings.Contains(r.Property, "(lab run "+id+")") {
			t.Errorf("%+v", r)
		}
	}
	if _, _, ok := p.labFor("kex/go-source@1", "go 1.24"); ok {
		t.Fatal("a run for Go 1.27 verified a change built with Go 1.24")
	}
	if rs, _, _ := p.labFor("kex/go-source@1", "go >=1.24"); !strings.Contains(rs[0].Detail, "answer which version") {
		t.Fatalf("a lower bound should ask for the exact version: %+v", rs)
	}
	if _, _, ok := p.labFor("kex/nginx@1", "openssl 3.5"); ok {
		t.Fatal("nginx has no run in this build")
	}
	if _, _, ok := (&Platform{}).labFor("kex/sshd@1", "openssh 9.6"); ok {
		t.Fatal("no registry, no verification")
	}
}
