package labrun

import (
	"context"
	"crypto/tls"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/lab"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
)

// TestGoRuns runs the four Go templates on the local toolchain: each
// template's own edit, built and served as a separate process, must pass
// V2 to V6 and V8 against every peer.
func TestGoRuns(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	openssl, _ := exec.LookPath("openssl")
	o := Options{Dir: t.TempDir(), Go: goBin, OpenSSL: openssl, Where: "sandbox", Log: t.Logf}
	runs, err := GoRuns(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 4 {
		t.Fatalf("%d runs", len(runs))
	}
	for _, r := range runs {
		if !r.Pass || !r.Valid() || r.Properties[2].Name != "V4" {
			t.Errorf("%s: %+v", r.ID, r.Properties)
		}
		t.Logf("%s V4: %s", r.ID, r.Properties[2].Detail)
	}
}

func TestSSHDRun(t *testing.T) {
	ssh, e1 := exec.LookPath("ssh")
	keygen, e2 := exec.LookPath("ssh-keygen")
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil || e1 != nil || e2 != nil || os.Getuid() != 0 {
		t.Skip("needs OpenSSH and root")
	}
	r, err := SSHDRun(context.Background(), Options{Dir: t.TempDir(), SSH: ssh, SSHD: sshd, Keygen: keygen, Where: "sandbox", Log: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Pass || !r.Valid() || len(r.Peers) != 4 || r.Properties[2].Name != "V4" {
		t.Fatalf("%+v", r)
	}
	t.Logf("V4: %s", r.Properties[2].Detail)
}

// TestNginxNeedsOpenSSL35: the nginx here runs with OpenSSL 3.0, where the
// template does not apply; the runner says so rather than record a run.
func TestNginxNeedsOpenSSL35(t *testing.T) {
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("no nginx")
	}
	out, _ := exec.Command(nginx, "-V").CombinedOutput()
	if !strings.Contains(string(out), "OpenSSL 3.0") {
		t.Skip("this nginx is not on OpenSSL 3.0")
	}
	_, err = NginxRun(context.Background(), Options{Dir: t.TempDir(), Where: "sandbox"}, nginx)
	if err == nil || !strings.Contains(err.Error(), "needs 3.5 or later") {
		t.Fatalf("%v", err)
	}
}

// TestELBRunsOnStandIns drives the load-balancer runner with local
// servers standing in for the twin's listeners: classical for the current
// policies, hybrid for the post-quantum ones. It checks the plumbing; the
// real runs need the twin.
func TestELBRunsOnStandIns(t *testing.T) {
	dir := t.TempDir()
	p, err := lab.NewPKI(dir, "twin.lab.example.test")
	if err != nil {
		t.Fatal(err)
	}
	classical, stop1, _ := lab.GoServer(p, []tls.CurveID{tls.X25519, tls.CurveP256})
	defer stop1()
	hybrid, stop2, _ := lab.GoServer(p, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256})
	defer stop2()
	listeners := map[string]string{}
	for from, to := range kex.ELBPairs() {
		listeners[from], listeners[to] = classical, hybrid
	}
	runs, err := ELBRuns(context.Background(), Options{Dir: dir, Where: "sandbox"}, listeners, "twin.lab.example.test", p)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != len(kex.ELBPairs()) {
		t.Fatalf("%d runs", len(runs))
	}
	for _, r := range runs {
		if !r.Pass || !strings.HasPrefix(r.Server, "elb ELBSecurityPolicy-") {
			t.Errorf("%s %s: %+v", r.ID, r.Server, r.Properties)
		}
	}
	delete(listeners, "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09")
	if _, err := ELBRuns(context.Background(), Options{Dir: dir}, listeners, "twin.lab.example.test", p); err == nil {
		t.Fatal("a missing listener went unnoticed")
	}
}

// TestPrune: a new run supersedes older ones of the same template, server
// and place, and nothing else.
func TestPrune(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mk := func(id, server, where string, at time.Time) labruns.Run {
		r := labruns.Run{Schema: labruns.Schema, ID: id, Template: "kex/sshd@1", Server: server, Where: where, Started: at, Finished: at}
		r.Seal()
		return r
	}
	old := []labruns.Run{mk("a", "openssh 9.6", "sandbox", t0), mk("b", "openssh 9.6", "lab", t0), mk("c", "openssh 10.0", "sandbox", t0)}
	if _, err := Write(dir, old); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("x"), 0o644)
	removed, err := Prune(dir, []labruns.Run{mk("d", "openssh 9.6", "sandbox", t0.Add(30*24*time.Hour))})
	if err != nil || len(removed) != 1 || filepath.Base(removed[0]) != "a.json" {
		t.Fatalf("removed %v %v", removed, err)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 3 {
		t.Fatalf("left %d files", len(left))
	}
}

// TestStacksNeedOpenSSL35: HAProxy and Apache here run with OpenSSL 3.0,
// where their templates do not apply; the runner says so.
func TestStacksNeedOpenSSL35(t *testing.T) {
	ran := 0
	if bin, err := exec.LookPath("haproxy"); err == nil {
		ran++
		_, err := HAProxyRun(context.Background(), Options{Dir: t.TempDir(), Where: "sandbox"}, bin)
		if err == nil || !strings.Contains(err.Error(), "needs 3.5 or later") && !strings.Contains(err.Error(), "collector") {
			t.Fatalf("haproxy: %v", err)
		}
		t.Log(err)
	}
	openssl, _ := exec.LookPath("openssl")
	if bin, err := exec.LookPath("apache2"); err == nil && openssl != "" {
		ran++
		_, err := ApacheRun(context.Background(), Options{Dir: t.TempDir(), Where: "sandbox", OpenSSL: openssl}, bin)
		if err == nil || !strings.Contains(err.Error(), "needs 3.5 or later") {
			t.Fatalf("apache: %v", err)
		}
		t.Log(err)
	}
	if ran == 0 {
		t.Skip("no haproxy or apache2")
	}
}

// TestListRunPlumbing drives the HAProxy and Apache runner's common path
// with Go servers standing in for the server (hybrid first when the list
// names the hybrid, classical otherwise), on a pretend OpenSSL 3.5: the
// collector, edit, three roles, matrix, V4 and the run's record.
func TestListRunPlumbing(t *testing.T) {
	o := Options{Dir: t.TempDir(), Where: "sandbox"}
	run, err := listRun(context.Background(), o, stack{client: "haproxy", file: "haproxy.cfg", raw: "OpenSSL 3.5.1 (pretend)",
		ssl: kex.ParseOpenSSL("OpenSSL 3.5.1"),
		src: func(list string) string {
			return "frontend web\n  bind :443 ssl crt /etc/haproxy/site.pem curves " + list + "\n"
		},
		collect: kex.HAProxy,
		launch: func(ctx context.Context, p *lab.PKI, list string) (string, func(), error) {
			curves := []tls.CurveID{tls.X25519, tls.CurveP256}
			if strings.Contains(list, "MLKEM") {
				curves = append([]tls.CurveID{tls.X25519MLKEM768}, curves...)
			}
			return lab.GoServer(p, curves)
		}})
	if err != nil {
		t.Fatal(err)
	}
	if run.Template != "kex/haproxy@1" || run.Server != "openssl 3.5" || !run.Pass || !run.Valid() || len(run.Properties) != 6 ||
		!strings.Contains(run.Candidate, "X25519MLKEM768") {
		t.Fatalf("%+v", run)
	}
	for _, p := range run.Properties {
		t.Logf("%s %v %s", p.Name, p.Pass, p.Detail)
	}
}
