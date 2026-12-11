package labrun

import (
	"context"
	"crypto/tls"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/lab"
)

// TestGoRuns runs the four Go templates on the local toolchain: each
// template's own edit, built and served as a separate process, must pass
// V2, V3, V5, V6 and V8 against every peer.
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
		if !r.Pass || !r.Valid() {
			t.Errorf("%s: %+v", r.ID, r.Properties)
		}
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
	if !r.Pass || !r.Valid() || len(r.Peers) != 4 {
		t.Fatalf("%+v", r)
	}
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
