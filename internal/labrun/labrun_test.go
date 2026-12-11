package labrun

import (
	"context"
	"os"
	"os/exec"
	"testing"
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
