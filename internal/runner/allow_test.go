package runner

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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

// TestCursor: a mark returns the end; the next read returns only the
// whole lines written since; a line still being written waits; a rotated
// file is read from its start.
func TestCursor(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	os.WriteFile(p, []byte("old 1\nold 2\n"), 0o600)
	_, mark, _, err := readFrom(p, &Cursor{Offset: -1}, 0)
	if err != nil || mark.Offset != 12 {
		t.Fatalf("mark: %+v %v", mark, err)
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("new 1\nnew 2\nhalf")
	lines, next, rotated, _ := readFrom(p, mark, 0)
	if len(lines) != 2 || lines[0] != "new 1" || rotated || next.Offset != 24 {
		t.Fatalf("since the mark: %q %+v", lines, next)
	}
	f.WriteString(" done\n")
	f.Close()
	if lines, next, _, _ = readFrom(p, next, 0); len(lines) != 1 || lines[0] != "half done" {
		t.Fatalf("completed line: %q", lines)
	}
	os.Rename(p, p+".1")
	os.WriteFile(p, []byte("fresh\n"), 0o600)
	if lines, _, rotated, _ = readFrom(p, next, 0); !rotated || len(lines) != 1 || lines[0] != "fresh" {
		t.Fatalf("after rotation: %q %v", lines, rotated)
	}
	// A cursor far behind reads only the newest max bytes, whole lines.
	big := strings.Repeat("0123456789\n", 100)
	os.WriteFile(p, []byte(big), 0o600)
	lines, _, _, _ = readFrom(p, &Cursor{Inode: inode(t, p), Offset: 0}, 55)
	if len(lines) != 4 {
		t.Fatalf("%d lines from 55 bytes", len(lines))
	}
}

func inode(t *testing.T, p string) uint64 {
	_, c, _, err := readFrom(p, &Cursor{Offset: -1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return c.Inode
}

// TestClients: the sshd-auth job returns identities, never lines.
func TestClients(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.log")
	os.WriteFile(p, []byte("2027-04-01T10:00:00Z host sshd[1]: Accepted publickey for deploy from 10.0.0.5 port 50000 ssh2: ED25519 SHA256:abc\n"+
		"2027-04-02T10:00:00Z host sshd[2]: Accepted publickey for deploy from 10.0.0.6 port 50001 ssh2: ED25519 SHA256:abc\n"+
		"2027-04-02T11:00:00Z host sshd[3]: Accepted password for root from 10.0.0.9 port 50002 ssh2\n"), 0o600)
	r := &Runner{Allow: Allow{Logs: []string{p}}}
	res := r.Run(context.Background(), Job{ID: "a", Kind: "sshd-auth", Path: p})
	if res.Error != "" || len(res.Clients) != 2 || res.Clients[0].ID != "deploy SHA256:abc" || res.Clients[0].Sessions != 2 || res.Cursor == nil {
		t.Fatalf("%+v", res)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "10.0.0.5") || strings.Contains(string(b), "Accepted") {
		t.Fatalf("a log line or address left the runner: %s", b)
	}
}
