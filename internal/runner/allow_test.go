package runner

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestAllow(t *testing.T) {
	a := Allow{Probe: []string{"*.internal.example.com:443", "10.20.0.0/16:22", "db.example.com:*"}, Logs: []string{"/var/log/nginx/*", "/var/log/auth.log"}}
	res := func(ips ...string) func(string) ([]netip.Addr, error) {
		return func(string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, s := range ips {
				out = append(out, netip.MustParseAddr(s))
			}
			return out, nil
		}
	}
	cases := []struct {
		target string
		ips    []string
		ok     bool
	}{
		{"api.internal.example.com:443", []string{"10.20.1.5"}, true},
		{"api.internal.example.com:8443", []string{"10.20.1.5"}, false},              // wrong port
		{"internal.example.com:443", []string{"10.20.1.5"}, false},                   // the wildcard needs a label
		{"evil.internal.example.com:443", []string{"169.254.169.254"}, false},        // metadata, never
		{"evil.internal.example.com:443", []string{"10.20.1.5", "127.0.0.1"}, false}, // one loopback answer spoils it
		{"10.20.3.4:22", nil, true},
		{"10.21.3.4:22", nil, false},
		{"db.example.com:5432", []string{"10.30.0.2"}, true},
	}
	for _, c := range cases {
		_, err := a.PermitProbe(c.target, res(c.ips...))
		if (err == nil) != c.ok {
			t.Errorf("%s %v: %v", c.target, c.ips, err)
		}
	}
	for p, ok := range map[string]bool{"/var/log/nginx/access.log": true, "/var/log/nginx/sub/x.log": false, "/var/log/auth.log": true,
		"/var/log/nginx/../shadow": false, "var/log/auth.log": false} {
		if (a.PermitLog(p) == nil) != ok {
			t.Errorf("log %s", p)
		}
	}
}

func TestReadTailRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("x\n"), 0o600)
	link := filepath.Join(dir, "access.log")
	if err := os.Symlink(secret, link); err != nil {
		t.Skip(err)
	}
	a := Allow{Logs: []string{dir + "/*"}}
	if err := a.PermitLog(link); err != nil {
		t.Fatal(err)
	}
	if _, err := readTail(link, 0); err == nil {
		t.Fatal("followed a symbolic link out of the allowed directory")
	} else {
		t.Logf("link refused: %v", err)
	}
}
