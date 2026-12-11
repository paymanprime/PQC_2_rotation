package lab

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestOtherStacks: how HAProxy, Apache and Caddy from Ubuntu 24.04 treat a
// hybrid group list. The rows that matter for templates: HAProxy refuses
// at configuration check; Apache passes its configuration check and then
// refuses to start; Caddy refuses at validation.
func TestOtherStacks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	p := pki(t)
	both := filepath.Join(p.Dir, "both.pem")
	c, _ := os.ReadFile(p.CertFile)
	k, _ := os.ReadFile(p.KeyFile)
	os.WriteFile(both, append(c, k...), 0o600)
	lists := []string{"X25519:P-256", "X25519MLKEM768:X25519", "?X25519MLKEM768/X25519:P-256"}
	if bin, err := exec.LookPath("haproxy"); err == nil {
		for _, l := range lists {
			cfg := filepath.Join(p.Dir, "h.cfg")
			os.WriteFile(cfg, []byte(fmt.Sprintf("defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:%d ssl crt %s curves %s\n  http-request return status 204\n", freePort(), both, l)), 0o644)
			out, err := exec.Command(bin, "-c", "-f", cfg).CombinedOutput()
			t.Logf("haproxy -c, curves %-30s ok=%v %s", l, err == nil, alert(string(out)))
			if (err == nil) != (l == lists[0]) {
				t.Fatal("haproxy result changed")
			}
		}
	}
	if bin, err := exec.LookPath("apache2"); err == nil {
		mods := "/usr/lib/apache2/modules"
		for _, l := range lists[:2] {
			dir := t.TempDir()
			conf := filepath.Join(dir, "a.conf")
			os.WriteFile(conf, []byte(fmt.Sprintf(`ServerRoot %[1]s
PidFile %[1]s/a.pid
LoadModule mpm_event_module %[2]s/mod_mpm_event.so
LoadModule authz_core_module %[2]s/mod_authz_core.so
LoadModule ssl_module %[2]s/mod_ssl.so
LoadModule socache_shmcb_module %[2]s/mod_socache_shmcb.so
ErrorLog %[1]s/error.log
Listen 127.0.0.1:%[3]d
ServerName lab.example.test
<VirtualHost 127.0.0.1:%[3]d>
  SSLEngine on
  SSLCertificateFile %[4]s
  SSLCertificateKeyFile %[5]s
  SSLOpenSSLConfCmd Groups %[6]s
</VirtualHost>
`, dir, mods, freePort(), p.CertFile, p.KeyFile, l)), 0o644)
			_, terr := exec.Command(bin, "-t", "-f", conf).CombinedOutput()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			serr := exec.CommandContext(ctx, bin, "-X", "-f", conf).Run()
			started := ctx.Err() != nil // still running when the timeout killed it
			cancel()
			el, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Logf("apache Groups %-24s configtest ok=%v, server started=%v %s", l, terr == nil, started, alert(string(el)))
			if terr != nil || started != (l == lists[0]) {
				t.Fatalf("apache result changed: %v %v", terr, serr)
			}
		}
	}
	if bin, err := exec.LookPath("caddy"); err == nil {
		for _, l := range []string{"x25519 secp256r1", "x25519mlkem768 x25519"} {
			cf := filepath.Join(p.Dir, "Caddyfile")
			os.WriteFile(cf, []byte(fmt.Sprintf("{\n  auto_https off\n  admin off\n}\nhttps://lab.example.test:%d {\n  tls %s %s {\n    curves %s\n  }\n  respond \"ok\"\n}\n", freePort(), p.CertFile, p.KeyFile, l)), 0o644)
			out, err := exec.Command(bin, "validate", "--config", cf, "--adapter", "caddyfile").CombinedOutput()
			t.Logf("caddy validate, curves %-22s ok=%v %s", l, err == nil, alert(string(out)))
			if (err == nil) != (l == "x25519 secp256r1") {
				t.Fatal("caddy result changed")
			}
		}
	}
}

func alert(s string) string {
	for _, l := range strings.Split(s, "\n") {
		for _, k := range []string{"unable to set", "cannot be set", "Wrong curve", "AH02312"} {
			if i := strings.Index(l, k); i >= 0 {
				return l[i:min(len(l), i+110)]
			}
		}
	}
	return ""
}

// TestStackLaunchers: the HAProxy and Apache launchers serve TLS with a
// classical list, as the lab runs need for baseline and rollback.
func TestStackLaunchers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	p := pki(t)
	ctx := context.Background()
	peer := GoPeer{Label: "go", Roots: p.Roots}
	if bin, err := exec.LookPath("haproxy"); err == nil {
		if ok, out := HAProxyCheck(bin, p, "X25519:P-256"); !ok {
			t.Fatalf("haproxy -c: %s", out)
		}
		addr, stop, err := HAProxy(ctx, bin, p, "X25519:P-256")
		if err != nil {
			t.Fatal(err)
		}
		r := peer.Connect(ctx, addr, name)
		stop()
		if !r.OK || r.Version != "TLS 1.3" {
			t.Fatalf("haproxy: %+v", r)
		}
	}
	if bin, err := exec.LookPath("apache2"); err == nil {
		addr, stop, err := Apache(ctx, bin, p, "X25519:P-256")
		if err != nil {
			t.Fatal(err)
		}
		r := peer.Connect(ctx, addr, name)
		stop()
		if !r.OK {
			t.Fatalf("apache: %+v", r)
		}
		if _, _, err := Apache(ctx, bin, p, "X25519MLKEM768:X25519"); err == nil || !strings.Contains(err.Error(), "AH02312") {
			t.Fatalf("apache with a list OpenSSL 3.0 rejects: %v", err)
		}
	}
}
