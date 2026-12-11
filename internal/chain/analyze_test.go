package chain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

var (
	now      = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	deadline = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	serial   int64
)

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func key(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var k crypto.Signer
	var err error
	switch kind {
	case "P-256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "P-384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "RSA":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issue creates a certificate for subject/pub signed by parent (self-signed
// when parent is nil).
func issue(t *testing.T, subject string, pub crypto.Signer, parent *ca, isCA bool, notAfter time.Time, dns ...string) *x509.Certificate {
	t.Helper()
	serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: subject},
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: notAfter, DNSNames: dns,
		BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	parentCert, signer := tmpl, pub
	if parent != nil {
		parentCert, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, pub.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAnalyze(t *testing.T) {
	far := now.AddDate(10, 0, 0)
	newRoot := func(name, kind string) *ca {
		k := key(t, kind)
		return &ca{issue(t, name, k, nil, true, far), k}
	}
	r256, r384, rRSA := newRoot("Root P-256", "P-256"), newRoot("Root P-384", "P-384"), newRoot("Root RSA", "RSA")

	kI256, kI384, kOld := key(t, "P-256"), key(t, "P-384"), key(t, "P-384")
	i256 := &ca{issue(t, "Issuing P-256", kI256, r384, true, far), kI256}                         // P-256 key under a P-384 root
	i384 := &ca{issue(t, "Issuing P-384", kI384, r384, true, far), kI384}                         // compliant
	x384 := issue(t, "Issuing P-384", kI384, r256, true, far)                                     // same name and key, cross-signed by the P-256 root
	iUnderRSA := &ca{issue(t, "Issuing old", kOld, rRSA, true, deadline.AddDate(0, 0, -1)), kOld} // expires before the deadline

	store := NewStore("test", 1, []*x509.Certificate{r256.cert, r384.cert, rRSA.cert}, nil)
	storeCCADB := NewStore("test+ccadb", 1, []*x509.Certificate{r256.cert, r384.cert, rRSA.cert}, []*x509.Certificate{i384.cert})

	lk := key(t, "P-256") // the leaf key may be P-256: the rule covers CA keys only
	leafUnder := func(p *ca, notAfter time.Time) *x509.Certificate {
		return issue(t, "www.example.test", lk, p, false, notAfter, "www.example.test")
	}
	long := deadline.AddDate(0, 3, 0)
	short := deadline.AddDate(0, 0, -20)

	cases := []struct {
		name     string
		store    *Store
		served   []*x509.Certificate
		want     Verdict
		replaced bool
	}{
		{"P-256 leaf under compliant chain", store, []*x509.Certificate{leafUnder(i384, long), i384.cert}, Pass, false},
		{"P-256 issuing CA under P-384 root", store, []*x509.Certificate{leafUnder(i256, long), i256.cert}, Fail, false},
		{"compliant issuing CA cross-signed by P-256 root, only cross-sign served", store, []*x509.Certificate{leafUnder(i384, long), x384}, Fail, false},
		{"same, compliant intermediate known from CCADB", storeCCADB, []*x509.Certificate{leafUnder(i384, long), x384}, AtRisk, false},
		{"both paths served", store, []*x509.Certificate{leafUnder(i384, long), i384.cert, x384}, PassWarn, false},
		{"served out of order with an unrelated extra certificate", store, []*x509.Certificate{leafUnder(i384, long), i256.cert, i384.cert}, Pass, false},
		{"intermediate expires before the deadline", store, []*x509.Certificate{leafUnder(iUnderRSA, long), iUnderRSA.cert}, Fail, false},
		{"leaf replaced before deadline, P-256 issuer", store, []*x509.Certificate{leafUnder(i256, short), i256.cert}, Fail, true},
		{"leaf replaced before deadline, compliant issuer", store, []*x509.Certificate{leafUnder(i384, short), i384.cert}, Pass, true},
		{"expired leaf", store, []*x509.Certificate{leafUnder(i384, now.AddDate(0, 0, -1)), i384.cert}, NotValidNow, false},
		{"untrusted root", NewStore("empty", 1, nil, nil), []*x509.Certificate{leafUnder(i384, long), i384.cert}, Incomplete, false},
		{"intermediate not served", store, []*x509.Certificate{leafUnder(i384, long)}, Incomplete, false},
		{"intermediate not served, known from CCADB", storeCCADB, []*x509.Certificate{leafUnder(i384, long)}, AtRisk, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := c.store.Analyze("www.example.test", c.served, now, deadline)
			if a.Verdict != c.want || a.Replaced != c.replaced {
				t.Fatalf("verdict %s replaced %v (%s); want %s replaced %v", a.Verdict, a.Replaced, a.Reason, c.want, c.replaced)
			}
		})
	}

	// Name mismatch is caught by DNSName.
	a := store.Analyze("other.example.test", []*x509.Certificate{leafUnder(i384, long), i384.cert}, now, deadline)
	if a.Verdict != NotValidNow {
		t.Fatalf("name mismatch: %s", a.Verdict)
	}
	// crypto/x509 returns every path it finds, not just the first.
	a = store.Analyze("www.example.test", []*x509.Certificate{leafUnder(i384, long), i384.cert, x384}, now, deadline)
	if len(a.ServedPaths) != 2 {
		t.Fatalf("want 2 served paths, got %d", len(a.ServedPaths))
	}
}

func TestIsP256(t *testing.T) {
	for kind, want := range map[string]bool{"P-256": true, "P-384": false, "RSA": false} {
		k := key(t, kind)
		if got := IsP256(issue(t, "x", k, nil, true, now.AddDate(1, 0, 0))); got != want {
			t.Errorf("%s: IsP256 = %v", kind, got)
		}
	}
}
