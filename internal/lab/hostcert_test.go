package lab

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/hostkey"
)

// TestHostCertificates shows the host-certificate option: the client
// trusts a host CA once, the server's key is replaced (P-256 to Ed25519),
// and the client connects before and after without any change to its
// known_hosts file. A certificate for the wrong name is refused.
func TestHostCertificates(t *testing.T) {
	sshd, err1 := exec.LookPath("/usr/sbin/sshd")
	ssh, err2 := exec.LookPath("ssh")
	keygen, err3 := exec.LookPath("ssh-keygen")
	if err1 != nil || err2 != nil || err3 != nil || os.Geteuid() != 0 {
		t.Skip("needs OpenSSH and root")
	}
	d := t.TempDir()
	run := func(name string, args ...string) {
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	gen := func(name, typ, bits string) string {
		p := filepath.Join(d, name)
		args := []string{"-q", "-t", typ, "-N", "", "-f", p}
		if bits != "" {
			args = append(args, "-b", bits)
		}
		run(keygen, args...)
		return p
	}
	ca, k1, k2, k3, user := gen("host_ca", "ed25519", ""), gen("host_p256", "ecdsa", "256"), gen("host_ed25519", "ed25519", ""), gen("host_wrong", "ed25519", ""), gen("user", "ed25519", "")
	run(keygen, hostkey.SignArgs(ca, k1+".pub", "web-1 p256", []string{"127.0.0.1"}, "-5m:+52w")...)
	run(keygen, hostkey.SignArgs(ca, k2+".pub", "web-1 ed25519", []string{"127.0.0.1"}, "-5m:+52w")...)
	run(keygen, hostkey.SignArgs(ca, k3+".pub", "wrong name", []string{"other.example.com"}, "-5m:+52w")...)
	pub, _ := os.ReadFile(user + ".pub")
	os.WriteFile(filepath.Join(d, "authorized_keys"), pub, 0o600)
	os.MkdirAll("/run/sshd", 0o755)
	port := freePort()
	caPub, _ := os.ReadFile(ca + ".pub")
	kh := filepath.Join(d, "known_hosts")
	os.WriteFile(kh, []byte(hostkey.KnownHostsCA([]string{fmt.Sprintf("[127.0.0.1]:%d", port)}, string(caPub))), 0o600)
	before, _ := os.ReadFile(kh)

	serve := func(key string) func() {
		p := filepath.Join(d, "sshd_config")
		os.WriteFile(p, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nHostCertificate %s-cert.pub\nPidFile none\nUsePAM no\nPermitRootLogin prohibit-password\nAuthorizedKeysFile %s\nStrictModes no\n",
			port, key, key, filepath.Join(d, "authorized_keys"))), 0o600)
		cmd := exec.Command(sshd, "-D", "-f", p)
		cmd.Start()
		waitPort(fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
		return func() { cmd.Process.Kill(); cmd.Wait() }
	}
	connect := func() (bool, string) {
		out, err := exec.Command(ssh, "-p", fmt.Sprint(port), "-i", user, "-o", "BatchMode=yes", "-o", "UserKnownHostsFile="+kh,
			"-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "root@127.0.0.1", "true").CombinedOutput()
		return err == nil, lastLine(string(out))
	}
	var res []string
	for _, c := range []struct {
		key  string
		want bool
	}{{k1, true}, {k2, true}, {k3, false}} {
		stop := serve(c.key)
		ok, msg := connect()
		stop()
		res = append(res, fmt.Sprintf("%s: %v %s", filepath.Base(c.key), ok, msg))
		if ok != c.want {
			t.Fatalf("%s: ok=%v %s", c.key, ok, msg)
		}
	}
	after, _ := os.ReadFile(kh)
	t.Logf("host certificates: %v; known_hosts unchanged: %v", res, bytes.Equal(before, after))
	if !bytes.Equal(before, after) {
		t.Fatal("known_hosts changed")
	}
}
