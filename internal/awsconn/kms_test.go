package awsconn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/fakeaws"
	"github.com/paymanprime/rotation_pqc/internal/fakegh"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
)

// TestKMSSignedAppToken has the token broker sign its JWT through KMS and
// spend it at (fake) GitHub, which verifies it with the app's public key.
func TestKMSSignedAppToken(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	fa := fakeaws.New()
	defer fa.Close()
	fa.Keys["arn:aws:kms:us-east-1:999988887777:key/app"] = key
	gh := fakegh.New("12345", &key.PublicKey)
	defer gh.Close()
	gh.Insts[7] = &fakegh.Installation{ID: 7, Account: "acme", Repos: map[string]bool{}, Perms: map[string]string{"contents": "read", "metadata": "read"}}
	gh.AddRepo(7, "acme", "infra", map[string]string{"README": "x"})
	signer := KMSSigner{C: &Client{Creds: Credentials{AccessKeyID: "ASIABROKER", SecretAccessKey: "x", SessionToken: "t"}, HTTP: fa.Client(),
		Endpoint: func(string, string) string { return fa.URL }}, Region: "us-east-1", KeyID: "arn:aws:kms:us-east-1:999988887777:key/app"}
	b := &ghapp.Broker{AppID: "12345", Signer: signer, Base: gh.TS.URL, HTTP: gh.TS.Client()}
	var repo struct{ Name string }
	if err := b.Client(ghapp.ScanScope(7, "infra")).Do(context.Background(), http.MethodGet, "/repos/acme/infra", nil, &repo); err != nil || repo.Name != "infra" {
		t.Fatal(err, repo)
	}
	// A wrong key id is refused by KMS, and the error reaches the caller.
	bad := signer
	bad.KeyID = "arn:aws:kms:us-east-1:999988887777:key/other"
	if _, err := ghapp.AppJWT(context.Background(), "12345", time.Now(), bad); err == nil {
		t.Fatal("unknown key signed")
	}
}

// TestKMSRunnerCA issues a runner certificate with the CA key held in KMS
// and verifies it with crypto/x509.
func TestKMSRunnerCA(t *testing.T) {
	fa := fakeaws.New()
	defer fa.Close()
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	fa.ECKeys["alias/runner-ca"] = caKey
	signer := KMSECDSA{C: &Client{Creds: Credentials{AccessKeyID: "ASIAX", SecretAccessKey: "x"}, HTTP: fa.Client(),
		Endpoint: func(string, string) string { return fa.URL }}, Region: "us-east-1", KeyID: "alias/runner-ca", Pub: &caKey.PublicKey}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Autopilot runner CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), SignatureAlgorithm: x509.ECDSAWithSHA384}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "runner-1", OrganizationalUnit: []string{"t-acme"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, SignatureAlgorithm: x509.ECDSAWithSHA384}
	ld, err := x509.CreateCertificate(rand.Reader, lt, ca, &leafKey.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(ld)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
}

// TestKMSMLDSA signs an evidence head's bytes through the KMS client as a
// RAW ML-DSA-65 message (the fake KMS holds a real key) and checks the
// 3,309-byte signature with crypto/mldsa; a message over 4,096 bytes is
// refused before any request.
func TestKMSMLDSA(t *testing.T) {
	fa := fakeaws.New()
	defer fa.Close()
	k, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	fa.MLDSAKeys["alias/evidence-mldsa"] = k
	c := &Client{Creds: Credentials{AccessKeyID: "ASIAX", SecretAccessKey: "x"}, HTTP: fa.Client(), Endpoint: func(string, string) string { return fa.URL }}
	s, err := KMSCASigner(context.Background(), c, "us-east-1", "alias/evidence-mldsa")
	if err != nil {
		t.Fatal(err)
	}
	ml := s.(KMSMLDSA)
	head := []byte(`{"at":"2027-06-02T00:10:00Z","hash":"…","schema":"autopilot.evidence-head/1","seq":25,"tenant":"t-acme"}`)
	sig, err := ml.SignMessage(context.Background(), head)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 3309 || mldsa.Verify(ml.Pub, head, sig, nil) != nil {
		t.Fatalf("signature of %d bytes does not verify", len(sig))
	}
	calls := len(fa.Calls)
	if _, err := ml.SignMessage(context.Background(), make([]byte, MaxRawMessage+1)); err == nil {
		t.Fatal("a message over 4,096 bytes was sent")
	}
	if len(fa.Calls) != calls {
		t.Fatal("the over-long message reached KMS")
	}
}
