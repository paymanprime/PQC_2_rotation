package lab

import (
	"context"
	"crypto/tls"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/logtap"
)

const tapFormat = `$time_iso8601 $remote_addr $connection_requests $ssl_protocol $ssl_curve "$http_user_agent" $status`

// TestNginxTap drives real handshakes through nginx and reads its logs
// with the tap: two successful classes and one failure the client caused.
func TestNginxTap(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil || os.Geteuid() != 0 {
		t.Skip("needs nginx and root")
	}
	p := pki(t)
	addr, access, errlog, stop, err := NginxLogged(context.Background(), bin, p, "X25519:prime256v1", tapFormat)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	get := func(ua string, curves []tls.CurveID) {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p.Roots, ServerName: name, CurvePreferences: curves}}}
		req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
		req.Host = name
		req.Header.Set("User-Agent", ua)
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
		}
		c.CloseIdleConnections()
	}
	for i := 0; i < 3; i++ {
		get("Go-http-client/1.1", nil)
	}
	for i := 0; i < 2; i++ {
		get("curl/8.5.0", []tls.CurveID{tls.CurveP256})
	}
	// A client that offers only a group the server does not accept.
	if ossl, err := exec.LookPath("openssl"); err == nil {
		exec.Command(ossl, "s_client", "-connect", addr, "-groups", "X448", "-brief").CombinedOutput()
	}
	time.Sleep(200 * time.Millisecond)
	f, _ := logtap.CompileFormat(tapFormat)
	a, _ := os.ReadFile(access)
	e, _ := os.ReadFile(errlog)
	tl, err := logtap.NginxAccess(f, strings.Split(strings.TrimSpace(string(a)), "\n"), logtap.DefaultClassifier)
	if err != nil {
		t.Fatal(err)
	}
	logtap.NginxErrors(strings.Split(string(e), "\n"), tl)
	t.Logf("access log line: %s", strings.Split(string(a), "\n")[0])
	for _, l := range strings.Split(string(e), "\n") {
		if strings.Contains(l, "SSL_do_handshake") {
			t.Logf("error log line: %s", l[strings.Index(l, "SSL_do_handshake"):])
		}
	}
	t.Logf("tally: handshakes %v failures %v groups %v reasons %v", tl.Handshakes, tl.Failures, tl.Groups, tl.Reasons)
	if tl.Groups["go"]["X25519"] != 3 || tl.Groups["openssl-clients"]["P-256"] != 2 || tl.Failures["unclassified"] != 1 {
		t.Fatalf("tally wrong")
	}
}

// TestSSHDTap reads the negotiated method from sshd's own log.
func TestSSHDTap(t *testing.T) {
	sshd, err1 := exec.LookPath("/usr/sbin/sshd")
	ssh, err2 := exec.LookPath("ssh")
	keygen, _ := exec.LookPath("ssh-keygen")
	if err1 != nil || err2 != nil || os.Geteuid() != 0 {
		t.Skip("needs OpenSSH and root")
	}
	dir := t.TempDir()
	for _, level := range []string{"VERBOSE", "DEBUG1"} {
		logf := dir + "/sshd-" + level + ".log"
		addr, stop, err := SSHDLogged(context.Background(), sshd, keygen, dir, "LogLevel "+level, logf)
		if err != nil {
			t.Fatal(err)
		}
		SSHPeer{Bin: ssh}.Connect(context.Background(), addr)
		SSHPeer{Bin: ssh, Kex: "curve25519-sha256"}.Connect(context.Background(), addr)
		time.Sleep(300 * time.Millisecond)
		stop()
		b, _ := os.ReadFile(logf)
		tl := logtap.NewTally()
		logtap.SSHD(strings.Split(string(b), "\n"), tl)
		t.Logf("LogLevel %-7s: %v", level, tl.Groups["ssh"])
		if level == "DEBUG1" && (tl.Groups["ssh"]["sntrup761x25519-sha512@openssh.com"] != 1 || tl.Groups["ssh"]["curve25519-sha256"] != 1) {
			t.Fatalf("sshd tap at DEBUG1: %v\n%s", tl.Groups, b)
		}
		if level == "VERBOSE" && len(tl.Groups["ssh"]) != 0 {
			t.Fatalf("method logged at VERBOSE: %v", tl.Groups)
		}
	}
	// A failed negotiation is visible at the default level.
	logf := dir + "/sshd-fail.log"
	addr, stop, err := SSHDLogged(context.Background(), sshd, keygen, dir, "KexAlgorithms sntrup761x25519-sha512@openssh.com", logf)
	if err != nil {
		t.Fatal(err)
	}
	SSHPeer{Bin: ssh, Kex: "curve25519-sha256"}.Connect(context.Background(), addr)
	time.Sleep(300 * time.Millisecond)
	stop()
	b, _ := os.ReadFile(logf)
	tl := logtap.NewTally()
	logtap.SSHD(strings.Split(string(b), "\n"), tl)
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "Unable to negotiate") {
			t.Logf("failure line (LogLevel INFO): %s", l)
		}
	}
	if tl.Failures["ssh"] != 1 || tl.Reasons["no matching key exchange method found"] != 1 {
		t.Fatalf("negotiation failure not counted: %+v\n%s", tl, b)
	}
}
