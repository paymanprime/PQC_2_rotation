package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/hostkey"
)

// TestHostKeyRotation runs the three stages against OpenSSH: a P-256 host
// key is replaced by Ed25519. Client A connects during stage 1 and learns
// the new key; client B does not, and fails closed at stage 3. Readiness
// computed from the server's own log says so before stage 3.
func TestHostKeyRotation(t *testing.T) {
	sshd, err1 := exec.LookPath("/usr/sbin/sshd")
	ssh, err2 := exec.LookPath("ssh")
	keygen, err3 := exec.LookPath("ssh-keygen")
	if err1 != nil || err2 != nil || err3 != nil || os.Geteuid() != 0 {
		t.Skip("needs OpenSSH and root")
	}
	d := t.TempDir()
	gen := func(name, typ string, bits string) string {
		p := filepath.Join(d, name)
		args := []string{"-q", "-t", typ, "-N", "", "-f", p}
		if bits != "" {
			args = append(args, "-b", bits)
		}
		if out, err := exec.Command(keygen, args...).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		return p
	}
	oldKey, newKey := gen("host_ecdsa", "ecdsa", "256"), gen("host_ed25519", "ed25519", "")
	userA, userB := gen("user_a", "ed25519", ""), gen("user_b", "ed25519", "")
	a, _ := os.ReadFile(userA + ".pub")
	b, _ := os.ReadFile(userB + ".pub")
	os.WriteFile(filepath.Join(d, "authorized_keys"), append(a, b...), 0o600)
	os.MkdirAll("/run/sshd", 0o755)
	port := freePort()
	cfg := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile none\nUsePAM no\nPermitRootLogin prohibit-password\nAuthorizedKeysFile %s\nStrictModes no\nLogLevel VERBOSE\n",
		port, oldKey, filepath.Join(d, "authorized_keys"))
	logf := filepath.Join(d, "sshd.log")
	run := func(conf string) func() {
		p := filepath.Join(d, "sshd_config")
		os.WriteFile(p, []byte(conf), 0o600)
		if out, err := exec.Command(sshd, "-t", "-f", p).CombinedOutput(); err != nil {
			t.Fatalf("sshd -t: %s", out)
		}
		cmd := exec.Command(sshd, "-D", "-E", logf, "-f", p)
		cmd.Start()
		waitPort(fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
		return func() { cmd.Process.Kill(); cmd.Wait() }
	}
	connect := func(user, kh, strict string) (bool, string) {
		out, err := exec.Command(ssh, "-p", fmt.Sprint(port), "-i", user, "-o", "BatchMode=yes", "-o", "UserKnownHostsFile="+kh,
			"-o", "StrictHostKeyChecking="+strict, "-o", "UpdateHostKeys=yes", "-o", "HostKeyAlgorithms=ecdsa-sha2-nistp256,ssh-ed25519",
			"root@127.0.0.1", "true").CombinedOutput()
		return err == nil, lastLine(string(out))
	}
	khA, khB := filepath.Join(d, "kh_a"), filepath.Join(d, "kh_b")
	keyTypes := func(kh string) string {
		out, _ := exec.Command(keygen, "-l", "-f", kh).CombinedOutput()
		var ts []string
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				ts = append(ts, strings.Trim(f[len(f)-1], "()"))
			}
		}
		return strings.Join(ts, ",")
	}

	// Stage 0: both clients know only the P-256 key.
	stop := run(cfg)
	connect(userA, khA, "accept-new")
	connect(userB, khB, "accept-new")
	stop()
	// Stage 1: offer both keys; only A connects.
	s1, err := hostkey.AddHostKey(cfg, newKey)
	if err != nil {
		t.Fatal(err)
	}
	stage1 := time.Now()
	os.WriteFile(logf, nil, 0o600)
	stop = run(s1)
	if ok, msg := connect(userA, khA, "yes"); !ok {
		t.Fatalf("A in stage 1: %s", msg)
	}
	stop()
	t.Logf("after stage 1: A knows %s; B knows %s", keyTypes(khA), keyTypes(khB))
	if keyTypes(khA) != "ECDSA,ED25519" || keyTypes(khB) != "ECDSA" {
		t.Fatal("A did not learn the new key")
	}
	// Stage 2: readiness from the server's log (bare lines: read time).
	lg, _ := os.ReadFile(logf)
	stage0 := []hostkey.Accepted{{Time: stage1.Add(-time.Hour), User: "root", KeyFP: fingerprint(t, keygen, userA)},
		{Time: stage1.Add(-time.Hour), User: "root", KeyFP: fingerprint(t, keygen, userB)}}
	sessions := append(stage0, hostkey.ParseAccepted(strings.Split(string(lg), "\n"), 2027, time.Now())...)
	r := hostkey.Ready(sessions, stage1, 90*24*time.Hour)
	t.Logf("readiness: %+v", r)
	if r.Ready || len(r.Remaining) != 1 || !strings.Contains(r.Remaining[0], fingerprint(t, keygen, userB)) {
		t.Fatal("readiness should name client B")
	}
	// Stage 3 anyway, to show what readiness protects against.
	s3, _ := hostkey.RemoveHostKey(s1, oldKey)
	stop = run(s3)
	okA, _ := connect(userA, khA, "yes")
	okB, msgB := connect(userB, khB, "yes")
	stop()
	t.Logf("after stage 3: A ok=%v knows %s; B ok=%v: %s", okA, keyTypes(khA), okB, msgB)
	if !okA || okB || keyTypes(khA) != "ED25519" {
		t.Fatal("stage 3 outcome")
	}
}

func fingerprint(t *testing.T, keygen, key string) string {
	out, err := exec.Command(keygen, "-l", "-f", key+".pub").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(out))[1]
}
