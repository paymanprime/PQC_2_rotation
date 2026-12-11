package lab

import (
	"context"
	"crypto/tls"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// TestV4TLS runs each attack against each peer through the tampering
// intermediary, in front of a Go server that prefers the hybrid and still
// accepts TLS 1.2.
func TestV4TLS(t *testing.T) {
	p := pki(t)
	ctx := context.Background()
	addr, stop, _ := GoServer(p, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256})
	defer stop()
	peers := []Peer{
		GoPeer{Label: "go1.24 default", Roots: p.Roots},
		FallbackPeer{Label: "go1.24 with classical retry", First: GoPeer{Label: "a", Roots: p.Roots},
			Fallback: GoPeer{Label: "b", Roots: p.Roots, Curves: []tls.CurveID{tls.X25519, tls.CurveP256}}},
	}
	if bin, err := exec.LookPath("openssl"); err == nil {
		peers = append(peers, OpenSSLPeer{Label: "openssl3.0 default", Bin: bin, CAFile: p.CAFile})
	}
	run := func(peer Peer, mode TLSMode) V4Outcome {
		tp, _ := NewTLSTamper(addr, mode)
		defer tp.Close()
		r := peer.Connect(ctx, tp.Addr(), name)
		f := tp.LastServerFlight()
		o := V4Outcome{Peer: peer.Name(), Attack: mode.String(), OK: r.OK, Error: r.Error, Applied: tp.Rewrites() > 0}
		if r.OK {
			o.Group, o.Hybrid = probe.GroupName(f.Group), probe.PostQuantum(f.Group)
		}
		return o
	}
	silent := map[string]int{}
	for _, peer := range peers {
		control := run(peer, 0)
		if !control.OK {
			t.Fatalf("%s: control failed: %s", peer.Name(), control.Error)
		}
		t.Logf("%-28s control: %s", peer.Name(), control.Group)
		for _, m := range []TLSMode{StripHybrid, StripShare, StripVersions, DropLarge} {
			o := run(peer, m)
			o.Silent = control.Hybrid && o.OK && !o.Hybrid
			if o.Silent {
				silent[peer.Name()]++
			}
			t.Logf("  %-26s applied=%-5v %s", m, o.Applied, o)
		}
	}
	// The correct client never connects without the hybrid; the client that
	// retries classically does, which is what V4 exists to catch.
	if silent["go1.24 default"] != 0 || silent["go1.24 with classical retry"] == 0 {
		t.Fatalf("silent downgrades: %v", silent)
	}
}

// TestV4SSH strips the post-quantum methods from the client's KEXINIT in
// front of OpenSSH's server.
func TestV4SSH(t *testing.T) {
	sshd, err1 := exec.LookPath("/usr/sbin/sshd")
	ssh, err2 := exec.LookPath("ssh")
	keygen, err3 := exec.LookPath("ssh-keygen")
	if err1 != nil || err2 != nil || err3 != nil || os.Geteuid() != 0 {
		t.Skip("needs OpenSSH and root")
	}
	ctx := context.Background()
	addr, stop, err := SSHD(ctx, sshd, keygen, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	pq := func(n string) bool { return strings.Contains(n, "sntrup") || strings.Contains(n, "mlkem") }
	for _, c := range []struct {
		label string
		strip func(string) bool
	}{{"control", func(string) bool { return false }}, {"strip post-quantum", pq}} {
		tp, _ := NewSSHTamper(addr, c.strip)
		r := SSHPeer{Label: "openssh default", Bin: ssh}.Connect(ctx, tp.Addr())
		t.Logf("%-20s rewrites=%d ok=%v kex=%s err=%s", c.label, tp.Rewrites(), r.OK, r.Kex, r.Err)
		if c.label == "control" && (!r.OK || !pq(r.Kex)) {
			t.Fatalf("control: %+v", r)
		}
		if c.label != "control" && (r.OK || tp.Rewrites() != 1) {
			t.Fatalf("tampered KEXINIT accepted: %+v", r)
		}
		tp.Close()
	}
	// A client that retries with classical methods after the failure ends
	// up classical: the pattern V4 flags.
	tp, _ := NewSSHTamper(addr, pq)
	defer tp.Close()
	first := SSHPeer{Bin: ssh}.Connect(ctx, tp.Addr())
	retry := SSHPeer{Bin: ssh, Kex: "curve25519-sha256"}.Connect(ctx, tp.Addr())
	if first.OK || !retry.OK || pq(retry.Kex) {
		t.Fatalf("retry pattern: %+v %+v", first, retry)
	}
	t.Logf("retry after failure: %s (silent downgrade)", retry.Kex)
}

// TestV4Property is V4 as labrun records it: the matrix's peers pass; a
// peer that retries classically fails it and is named.
func TestV4Property(t *testing.T) {
	p := pki(t)
	ctx := context.Background()
	addr, stop, _ := GoServer(p, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256})
	defer stop()
	good := []Peer{GoPeer{Label: "go default", Roots: p.Roots}, GoPeer{Label: "go X25519 only", Roots: p.Roots, Curves: []tls.CurveID{tls.X25519}}}
	outs, v4 := V4TLS(ctx, addr, name, good)
	if !v4.Pass || len(outs) != 10 {
		t.Fatalf("matrix peers: %+v %d", v4, len(outs))
	}
	t.Logf("%s: %s", v4.ID, v4.Detail)
	retry := FallbackPeer{Label: "go with classical retry", First: GoPeer{Label: "a", Roots: p.Roots},
		Fallback: GoPeer{Label: "b", Roots: p.Roots, Curves: []tls.CurveID{tls.X25519, tls.CurveP256}}}
	_, v4 = V4TLS(ctx, addr, name, append(good, retry))
	if v4.Pass || len(v4.Failures) == 0 || !strings.Contains(v4.Failures[0], "go with classical retry") {
		t.Fatalf("retrying peer: %+v", v4)
	}
	t.Logf("%s: %s; %s", v4.ID, v4.Detail, v4.Failures[0])
	_, v4 = V4TLS(ctx, addr, name, good[1:])
	if v4.Pass {
		t.Fatal("V4 passed with no hybrid peer")
	}
}
