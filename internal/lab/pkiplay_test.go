package lab

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	pkiplay "github.com/paymanprime/rotation_pqc/internal/pki"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T, name string, curve elliptic.Curve) ca {
	k, _ := ecdsa.GenerateKey(curve, rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (c ca) serve(t *testing.T) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "svc"}, DNSNames: []string{"svc.lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &k.PublicKey, c.key)
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { conn.(*tls.Conn).Handshake(); conn.Close() }()
		}
	}()
	return ln.Addr().String()
}

// workload is a relying party that reads its trust bundle once, at start,
// as most TLS stacks do.
type workload struct {
	bundle string
	pool   *x509.CertPool
}

func (w *workload) start() {
	b, _ := os.ReadFile(w.bundle)
	w.pool = x509.NewCertPool()
	w.pool.AppendCertsFromPEM(b)
}

func (w *workload) call(addr string) error {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{RootCAs: w.pool, ServerName: "svc.lab.test"})
	if err == nil {
		c.Close()
	}
	return err
}

// TestPlaybookOnGoTLS walks the five steps with real TLS: three workloads,
// an old P-256 root and a new P-384 root (the interim path Choose picks
// when a relying party cannot take ML-DSA). It shows the two mistakes the
// gates prevent: switching issuance before distribution, and treating a
// changed file as a loaded trust store.
func TestPlaybookOnGoTLS(t *testing.T) {
	dir := t.TempDir()
	oldCA, newCA := newCA(t, "Corp Root 2021", elliptic.P256()), newCA(t, "Corp Root 2027", elliptic.P384())
	oldSrv, newSrv := oldCA.serve(t), newCA.serve(t)
	ws := map[string]*workload{}
	for _, n := range []string{"payments", "ledger", "search"} {
		w := &workload{bundle: filepath.Join(dir, n+".pem")}
		os.WriteFile(w.bundle, oldCA.pem, 0o644)
		w.start()
		ws[n] = w
	}
	failures := func(addr string) (n int) {
		for _, w := range ws {
			if w.call(addr) != nil {
				n++
			}
		}
		return n
	}
	// The mistake: switch issuance first.
	early := failures(newSrv)
	t.Logf("switch before distributing: %d of 3 workloads refuse the new certificate", early)

	oldF, _ := pkiplay.Fingerprint(oldCA.pem)
	newF, _ := pkiplay.Fingerprint(newCA.pem)
	now := time.Date(2027, 5, 17, 9, 0, 0, 0, time.UTC)
	p := pkiplay.NewPlan(oldF, pkiplay.Decision{Alg: "P-384", Interim: true}, []string{"payments", "ledger", "search"}, []string{"payments", "ledger", "search"},
		90*24*time.Hour, 24*time.Hour, 5*time.Minute)
	p.New = newF
	if err := p.Advance(now); err != nil {
		t.Fatal(err)
	}
	// Step 2: every bundle file gets both anchors.
	for n, w := range ws {
		b, _ := os.ReadFile(w.bundle)
		os.WriteFile(w.bundle, pkiplay.MergeBundle(b, newCA.pem), 0o644)
		p.Distributed[n] = now
	}
	if err := p.Advance(now); err != nil {
		t.Fatal(err)
	}
	// Step 3, the trap: a fresh process reading the new file accepts, the
	// running workload does not.
	fresh := &workload{bundle: ws["payments"].bundle}
	fresh.start()
	freshOK, runningErr := fresh.call(newSrv) == nil, ws["payments"].call(newSrv)
	stale := failures(newSrv)
	t.Logf("after distribution: fresh process accepts=%v; running workloads refusing: %d of 3 (%v)", freshOK, stale, runningErr)
	p.Accepted["payments"] = pkiplay.Acceptance{At: now.Add(time.Hour), Through: "fresh-process", OK: freshOK}
	if err := p.Advance(now.Add(time.Hour)); err == nil {
		t.Fatal("gate 3 accepted a fresh-process test")
	}
	// Restart (a rolling restart in production), then test through the running process.
	for n, w := range ws {
		w.start()
		err := w.call(newSrv)
		p.Accepted[n] = pkiplay.Acceptance{At: now.Add(2 * time.Hour), Through: "running-process", OK: err == nil}
	}
	if err := p.Advance(now.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Step 4: switch. Old and new certificates are both accepted.
	if err := p.RecordSwitch(now.Add(3 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Logf("after the switch: refusals of new certificates %d, of old certificates %d", failures(newSrv), failures(oldSrv))
	if failures(newSrv) != 0 || failures(oldSrv) != 0 {
		t.Fatal("refusals after the switch")
	}
	// Step 5 too early: the gate refuses; doing it anyway breaks the
	// servers that still hold old-hierarchy certificates.
	if err := p.Advance(now.Add(4 * time.Hour)); err == nil {
		t.Fatal("retired early")
	}
	for _, w := range ws {
		b, _ := os.ReadFile(w.bundle)
		left, _ := pkiplay.RemoveFromBundle(b, oldF)
		os.WriteFile(w.bundle, left, 0o644)
		w.start()
	}
	broken := failures(oldSrv)
	t.Logf("old anchor removed while old certificates are valid: %d of 3 workloads refuse them; gate opens at %s", broken, p.RetireAfter().Format(time.RFC3339))
	if early != 3 || freshOK != true || runningErr == nil || stale != 3 || broken != 3 || failures(newSrv) != 0 {
		t.Fatal("unexpected outcome")
	}
	if err := p.Advance(p.RetireAfter()); err != nil || p.Step != pkiplay.Retire {
		t.Fatal(err, p.Step)
	}
}
