package lab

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
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

const name = "lab.example.test"

func pki(t *testing.T) *PKI {
	p, err := NewPKI(t.TempDir(), name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRecorder(t *testing.T) {
	p := pki(t)
	ctx := context.Background()
	addr, stop, _ := GoServer(p, nil)
	defer stop()
	rec, _ := NewRecorder(addr)
	defer rec.Close()
	rec.Arm(ctx)
	r := GoPeer{Label: "go", Roots: p.Roots}.Connect(ctx, rec.Addr(), name)
	w := rec.Wait()
	if !r.OK || w.Group != probe.GroupX25519MLKEM768 || w.HRR || w.ClientHellos != 1 || w.RoundTrips != 1 {
		t.Fatalf("default: %+v %+v", r, w)
	}
	// ML-KEM-768 ciphertext (1,088 bytes) plus the X25519 share is in the ServerHello.
	if w.FirstFlightBytes < 1120 || len(w.KeyShares) != 2 || w.KeyShares[0] != probe.GroupX25519MLKEM768 {
		t.Fatalf("first flight %d bytes, shares %v", w.FirstFlightBytes, w.KeyShares)
	}
	// The same client against a classical-only server, for the size difference.
	addr3, stop3, _ := GoServer(p, []tls.CurveID{tls.X25519, tls.CurveP256})
	defer stop3()
	rec3, _ := NewRecorder(addr3)
	defer rec3.Close()
	rec3.Arm(ctx)
	GoPeer{Label: "go", Roots: p.Roots}.Connect(ctx, rec3.Addr(), name)
	c := rec3.Wait()
	t.Logf("server first flight: hybrid %d bytes, classical %d bytes (+%d); client key shares %v", w.FirstFlightBytes, c.FirstFlightBytes, w.FirstFlightBytes-c.FirstFlightBytes, w.KeyShares)
	// A client that sends only an X25519 share to a P-256-only server costs a round trip.
	addr2, stop2, _ := GoServer(p, []tls.CurveID{tls.CurveP256})
	defer stop2()
	rec2, _ := NewRecorder(addr2)
	defer rec2.Close()
	rec2.Arm(ctx)
	GoPeer{Label: "go-x25519", Roots: p.Roots, Curves: []tls.CurveID{tls.X25519, tls.CurveP256}}.Connect(ctx, rec2.Addr(), name)
	if w := rec2.Wait(); !w.HRR || w.ClientHellos != 2 || w.RoundTrips != 2 || w.Group != probe.GroupP256 {
		t.Fatalf("retry: %+v", w)
	}
}

func peers(p *PKI) []Peer {
	ps := []Peer{
		GoPeer{Label: "go1.24 default", Roots: p.Roots},
		GoPeer{Label: "go1.24 x25519", Roots: p.Roots, Curves: []tls.CurveID{tls.X25519}},
		GoPeer{Label: "go1.24 p256", Roots: p.Roots, Curves: []tls.CurveID{tls.CurveP256}},
	}
	if bin, err := exec.LookPath("openssl"); err == nil {
		ps = append(ps, OpenSSLPeer{Label: "openssl3.0 default", Bin: bin, CAFile: p.CAFile},
			OpenSSLPeer{Label: "openssl3.0 P-256", Bin: bin, CAFile: p.CAFile, Groups: "P-256"})
	}
	return ps
}

func props(ps []Property) map[string]Property {
	m := map[string]Property{}
	for _, p := range ps {
		m[p.ID[:2]] = p
	}
	return m
}

func TestMatrixGo(t *testing.T) {
	p := pki(t)
	ctx := context.Background()
	base, s1, _ := GoServer(p, []tls.CurveID{tls.X25519, tls.CurveP256})
	defer s1()
	good, s2, _ := GoServer(p, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256})
	defer s2()
	back, s3, _ := GoServer(p, []tls.CurveID{tls.X25519, tls.CurveP256})
	defer s3()
	m, _ := Run(ctx, map[string]string{"baseline": base, "candidate": good, "rollback": back}, name, peers(p))
	for _, pr := range Check(m, Budget{ServerFirstFlightMax: 14600}, nil) {
		if !pr.Pass {
			t.Errorf("good candidate: %s: %v", pr.ID, pr.Failures)
		}
	}
	// A candidate that drops P-256 loses the P-256-only peers (V3).
	drop, s4, _ := GoServer(p, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	defer s4()
	m, _ = Run(ctx, map[string]string{"baseline": base, "candidate": drop}, name, peers(p))
	if v3 := props(Check(m, Budget{}, nil))["V3"]; v3.Pass || len(v3.Failures) < 1 {
		t.Fatalf("V3 should fail: %+v", v3)
	}
	// A candidate limited to P-256 negotiates no hybrid (V2) and adds round trips (V6).
	p256, s5, _ := GoServer(p, []tls.CurveID{tls.CurveP256})
	defer s5()
	m, _ = Run(ctx, map[string]string{"baseline": base, "candidate": p256}, name, peers(p))
	got := props(Check(m, Budget{}, nil))
	if got["V2"].Pass || got["V6"].Pass {
		t.Fatalf("V2 and V6 should fail: %+v %+v", got["V2"], got["V6"])
	}
}

func TestNginxOnOpenSSL30(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil || os.Getuid() != 0 {
		t.Skip("needs nginx and root")
	}
	p := pki(t)
	for _, c := range []struct {
		curves string
		ok     bool
	}{
		{"X25519:prime256v1", true},
		{"", true},
		{"X25519MLKEM768:X25519", false},             // name unknown to OpenSSL 3.0
		{"?X25519MLKEM768/X25519:prime256v1", false}, // tier syntax unknown to OpenSSL 3.0
	} {
		ok, out := NginxTest(bin, p, c.curves)
		if ok != c.ok {
			t.Errorf("nginx -t with %q: %v\n%s", c.curves, ok, out)
		}
		t.Logf("nginx -t %-36q -> %v: %s", c.curves, ok, lastLine(out))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base, stop1, err := Nginx(ctx, bin, p, "X25519:prime256v1")
	if err != nil {
		t.Fatal(err)
	}
	defer stop1()
	cand, stop2, err := Nginx(ctx, bin, p, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	m, _ := Run(ctx, map[string]string{"baseline": base, "candidate": cand}, name, peers(p))
	got := props(Check(m, Budget{}, nil))
	// On OpenSSL 3.0 nothing can negotiate a hybrid: V2 fails, as the
	// template's precondition (OpenSSL 3.5) predicts; V3 and V5 hold.
	if got["V2"].Pass || !got["V3"].Pass || !got["V5"].Pass {
		t.Fatalf("%+v", got)
	}
	for _, o := range m["candidate"] {
		t.Logf("candidate %-20s ok=%v group=%s", o.Peer, o.Result.OK, probe.GroupName(o.Wire.Group))
	}
}

func TestSSHD96(t *testing.T) {
	sshd, err1 := exec.LookPath("sshd")
	if err1 != nil {
		sshd = "/usr/sbin/sshd"
	}
	ssh, err2 := exec.LookPath("ssh")
	keygen, err3 := exec.LookPath("ssh-keygen")
	if _, err := os.Stat(sshd); err != nil || err2 != nil || err3 != nil || os.Getuid() != 0 {
		t.Skip("needs OpenSSH and root")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	baseline := "curve25519-sha256,ecdh-sha2-nistp256"
	base, stop1, err := SSHD(ctx, sshd, keygen, dir, "KexAlgorithms "+baseline)
	if err != nil {
		t.Fatal(err)
	}
	defer stop1()
	info, err := ReadSSHKexinit(ctx, base)
	if err != nil || strings.Join(info.Kex, ",") != baseline {
		t.Fatalf("KEXINIT: %+v %v", info, err)
	}
	// The template reads the version from the banner and writes a list the server knows.
	repo := t.TempDir()
	os.WriteFile(filepath.Join(repo, "sshd_config"), []byte("KexAlgorithms "+baseline+"\n"), 0o644)
	fs := kex.SSHD(repo, kex.ParseSSHBanner(info.Banner))
	if len(fs) != 1 || fs[0].Status != kex.Change {
		t.Fatalf("finding: %+v", fs)
	}
	t.Logf("banner %q -> KexAlgorithms %s", info.Banner, fs[0].Target)
	cand, stop2, err := SSHD(ctx, sshd, keygen, dir, "KexAlgorithms "+fs[0].Target)
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	def := SSHPeer{Label: "openssh default", Bin: ssh}
	classical := SSHPeer{Label: "openssh classical", Bin: ssh, Kex: "curve25519-sha256"}
	if r := def.Connect(ctx, cand); !r.OK || r.Kex != "sntrup761x25519-sha512@openssh.com" {
		t.Fatalf("V2: %+v", r)
	}
	if r := def.Connect(ctx, base); !r.OK || r.Kex != "curve25519-sha256" {
		t.Fatalf("baseline: %+v", r)
	}
	if r := classical.Connect(ctx, cand); !r.OK || r.Kex != "curve25519-sha256" {
		t.Fatalf("V3: %+v", r)
	}
	// Names this server does not know stop it from starting.
	for _, bad := range []string{"sntrup761x25519-sha512", "mlkem768x25519-sha256"} {
		if _, stop, err := SSHD(ctx, sshd, keygen, dir, "KexAlgorithms "+bad+",curve25519-sha256"); err == nil {
			stop()
			t.Errorf("%s accepted by OpenSSH 9.6", bad)
		} else {
			t.Logf("%s: %v", bad, err)
		}
	}
}

// TestRehearsal runs a month's rehearsal of the Go-source template, and
// one of a deliberately broken rollback that leaves the hybrid in place.
func TestRehearsal(t *testing.T) {
	p := pki(t)
	base := []tls.CurveID{tls.X25519, tls.CurveP256}
	good := Rehearse(context.Background(), GoTemplate(p, base), name, peers(p), time.Date(2027, 4, 30, 2, 0, 0, 0, time.UTC))
	broken := GoTemplate(p, base)
	broken.Rollback = broken.Candidate
	bad := Rehearse(context.Background(), broken, name, peers(p), time.Date(2027, 4, 30, 2, 0, 0, 0, time.UTC))
	for _, pr := range bad.Properties {
		if !pr.Pass {
			t.Logf("broken rollback: %s: %s", pr.ID, pr.Detail)
		}
	}
	if !good.Pass || bad.Pass {
		t.Fatalf("good %+v\nbad %+v", good, bad)
	}
}
