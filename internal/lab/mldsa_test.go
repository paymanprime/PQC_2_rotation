package lab

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// pqPeers returns the relying parties available on this host, each with
// its own trust bundle.
func pqPeers(t *testing.T, bundle string, partial bool) []Peer {
	b, _ := os.ReadFile(bundle)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(b) // an ML-DSA certificate is parsed and kept; Go before 1.27 cannot verify with it
	ps := []Peer{GoPeer{Label: goLabel(), Roots: pool}}
	if bin, err := exec.LookPath("openssl"); err == nil {
		ps = append(ps, OpenSSLPeer{Label: "OpenSSL 3.0 (system)", Bin: bin, CAFile: bundle})
	}
	if _, err := exec.LookPath("java"); err == nil {
		ps = append(ps, ScriptPeer{Label: "Java 21", Argv: []string{"java", filepath.Join(PQDir(), "Client.java")}, CAFile: bundle})
	}
	if _, err := exec.LookPath("node"); err == nil {
		ps = append(ps, ScriptPeer{Label: "Node 22 (OpenSSL 3.5)", Argv: []string{"node", filepath.Join(PQDir(), "client.js")}, CAFile: bundle})
	}
	extra := []string(nil)
	if partial {
		extra = []string{"partial"}
	}
	ps = append(ps, ScriptPeer{Label: "OpenSSL 4.0 (pyOpenSSL)", Argv: []string{"python3", "-I", filepath.Join(PQDir(), "client_pyopenssl.py")}, CAFile: bundle, Extra: extra})
	return ps
}

type pqCase struct {
	server, bundle string
	partial        bool
}

// TestMLDSARelyingParties answers the two questions the PKI playbook
// depends on. Step 2: does adding an ML-DSA root to a trust bundle break a
// relying party that cannot use it? Step 3: which relying parties accept a
// server whose chain comes from the new hierarchy?
func TestMLDSARelyingParties(t *testing.T) {
	if err := PQAvailable(); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	hs, err := MakePKI(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ec", "pq", "mixed", "pq44"} {
		h := hs[n]
		t.Logf("hierarchy %-6s keys %v: root %d, issuer %d, leaf %d bytes DER", n, h.Keys, h.Root, h.Iss, h.Leaf)
	}
	j := func(p ...string) string { return filepath.Join(p...) }
	old, both, iss := j(dir, "old.pem"), j(dir, "both.pem"), j(dir, "issuer-anchor.pem")
	Bundle(old, j(hs["ec"].Dir, "root.pem"))
	Bundle(both, j(hs["ec"].Dir, "root.pem"), j(hs["pq"].Dir, "root.pem"))
	Bundle(iss, j(hs["pq"].Dir, "issuer.pem"))

	servers := map[string][2]string{
		"ec":           {j(hs["ec"].Dir, "chain.pem"), j(hs["ec"].Dir, "key.pem")},
		"pq":           {j(hs["pq"].Dir, "chain.pem"), j(hs["pq"].Dir, "key.pem")},
		"mixed":        {j(hs["mixed"].Dir, "chain.pem"), j(hs["mixed"].Dir, "key.pem")},
		"pq leaf only": {j(hs["pq"].Dir, "leaf.pem"), j(hs["pq"].Dir, "key.pem")},
	}
	addrs := map[string]string{}
	for name, s := range servers {
		addr, stop, err := PQServer(s[0], s[1])
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		addrs[name] = addr
	}
	cases := []pqCase{{"ec", both, false}, {"pq", both, false}, {"mixed", both, false}, {"pq", old, false}, {"pq leaf only", iss, false}, {"pq leaf only", iss, true}}
	got := map[string]map[string]PeerResult{}
	for _, c := range cases {
		key := fmt.Sprintf("%s / %s", c.server, filepath.Base(c.bundle))
		if c.partial {
			key += " (partial chain allowed)"
		}
		got[key] = map[string]PeerResult{}
		rec, _ := NewRecorder(addrs[c.server])
		for _, p := range pqPeers(t, c.bundle, c.partial) {
			rec.Arm(context.Background())
			r := p.Connect(context.Background(), rec.Addr(), "svc.lab.test")
			w := rec.Wait()
			got[key][p.Name()] = r
			detail := r.Error
			if r.OK {
				detail = fmt.Sprintf("group %s, server flight %d bytes", probe.GroupName(w.Group), w.FirstFlightBytes)
			}
			if len(detail) > 110 {
				detail = detail[:110]
			}
			t.Logf("%-46s %-24s ok=%-5v %s", key, p.Name(), r.OK, detail)
		}
		rec.Close()
	}
	want := func(key, peer string, ok bool) {
		r, seen := got[key][peer]
		if seen && r.OK != ok {
			t.Errorf("%s, %s: ok=%v, want %v (%s)", key, peer, r.OK, ok, r.Error)
		}
	}
	// Step 2 is safe for every relying party: the extra ML-DSA root breaks nobody.
	for p := range got["ec / both.pem"] {
		want("ec / both.pem", p, true)
	}
	// Step 3 separates them.
	for _, k := range []string{"pq / both.pem", "mixed / both.pem"} {
		// Go before 1.27 has no ML-DSA. Go 1.27 verifies ML-DSA chains but
		// leaves ML-DSA out of signature_algorithms_cert, so this OpenSSL
		// server has no chain to send (TestGo127MLDSA measures both sides).
		want(k, goLabel(), false)
		want(k, "OpenSSL 3.0 (system)", false)
		want(k, "Java 21", false)
		want(k, "Node 22 (OpenSSL 3.5)", true)
		want(k, "OpenSSL 4.0 (pyOpenSSL)", true)
	}
	for p := range got["pq / old.pem"] {
		want("pq / old.pem", p, false)
	}
	want("pq leaf only / issuer-anchor.pem", "OpenSSL 4.0 (pyOpenSSL)", false)
	want("pq leaf only / issuer-anchor.pem (partial chain allowed)", "OpenSSL 4.0 (pyOpenSSL)", true)
	if strings.Contains(fmt.Sprint(got), "panic") {
		t.Fatal("a peer panicked")
	}
}

// TestMLDSAFlightSizes measures the server's first flight for each chain
// shape with the OpenSSL 4.0 client, against the V6 budget of 14,600 bytes
// (ten TCP segments: a larger flight costs a round trip on a new connection).
func TestMLDSAFlightSizes(t *testing.T) {
	if err := PQAvailable(); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	hs, err := MakePKI(dir)
	if err != nil {
		t.Fatal(err)
	}
	all := filepath.Join(dir, "all.pem")
	Bundle(all, filepath.Join(hs["ec"].Dir, "root.pem"), filepath.Join(hs["pq"].Dir, "root.pem"), filepath.Join(hs["pq44"].Dir, "root.pem"),
		filepath.Join(hs["pq"].Dir, "issuer.pem"), filepath.Join(hs["pq44"].Dir, "issuer.pem"))
	shapes := []struct{ name, chain, key string }{
		{"P-384 CAs, P-256 leaf (today)", "ec/chain.pem", "ec/key.pem"},
		{"ML-DSA-65 issuer, P-256 leaf", "mixed/chain.pem", "mixed/key.pem"},
		{"ML-DSA-44 issuer and leaf", "pq44/chain.pem", "pq44/key.pem"},
		{"ML-DSA-65 issuer and leaf", "pq/chain.pem", "pq/key.pem"},
		{"ML-DSA-44 leaf only (issuer as anchor)", "pq44/leaf.pem", "pq44/key.pem"},
		{"ML-DSA-65 leaf only (issuer as anchor)", "pq/leaf.pem", "pq/key.pem"},
	}
	budget := Budget{ServerFirstFlightMax: 14600}
	peer := ScriptPeer{Label: "OpenSSL 4.0", Argv: []string{"python3", "-I", filepath.Join(PQDir(), "client_pyopenssl.py")}, CAFile: all, Extra: []string{"partial"}}
	for _, s := range shapes {
		addr, stop, err := PQServer(filepath.Join(dir, s.chain), filepath.Join(dir, s.key))
		if err != nil {
			t.Fatal(err)
		}
		rec, _ := NewRecorder(addr)
		rec.Arm(context.Background())
		r := peer.Connect(context.Background(), rec.Addr(), "svc.lab.test")
		w := rec.Wait()
		rec.Close()
		stop()
		if !r.OK {
			t.Fatalf("%s: %s", s.name, r.Error)
		}
		t.Logf("%-40s group %-15s first flight %6d bytes  within V6 budget: %v", s.name, probe.GroupName(w.Group), w.FirstFlightBytes, w.FirstFlightBytes <= budget.ServerFirstFlightMax)
	}
}

// goLabel names the Go peer by the toolchain the test runs on.
func goLabel() string {
	v := strings.TrimPrefix(runtime.Version(), "go")
	if parts := strings.SplitN(v, ".", 3); len(parts) >= 2 {
		v = parts[0] + "." + parts[1]
	}
	return "Go " + v
}

// goHasMLDSA reports whether this toolchain is Go 1.27 or later, the first
// release with ML-DSA in crypto/x509 and crypto/tls.
func goHasMLDSA() bool {
	var major, minor int
	if _, err := fmt.Sscanf(runtime.Version(), "go%d.%d", &major, &minor); err != nil {
		return false // a development build: make no claim
	}
	return major > 1 || (major == 1 && minor >= 27)
}
