package chain

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/chain/chromeroots"
)

// The golden numbers describe Chrome Root Store version 45 as fetched on
// 10 December 2026. A newer store will fail this test on purpose, so that a
// person reviews the change before it ships.
func TestChromeRootStore(t *testing.T) {
	certs, err := os.ReadFile("chromeroots/root_store.certs")
	if err != nil {
		t.Fatal(err)
	}
	proto, err := os.ReadFile("chromeroots/root_store.textproto")
	if err != nil {
		t.Fatal(err)
	}
	s, err := LoadChrome(certs, proto)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	var p256, constrained int
	for _, a := range s.Anchors {
		counts[KeyType(a.Cert)]++
		if IsP256(a.Cert) {
			p256++
			t.Logf("P-256 root: %s (constrained %v)", a.Cert.Subject, a.Constrained)
		}
		if a.Constrained {
			constrained++
		}
	}
	t.Logf("version %d, %d anchors, %d constrained, by key: %v", s.Version, len(s.Anchors), constrained, counts)
	if s.Version != 45 || len(s.Anchors) != 95 || p256 != 3 {
		t.Fatalf("unexpected store: version %d, %d anchors, %d P-256", s.Version, len(s.Anchors), p256)
	}
}

// The embedded files are exactly the ones SOURCE pins, so a change to them
// cannot ship without a matching change to the record of where they came
// from (scripts/rootstore.sh writes both).
func TestRootStoreSource(t *testing.T) {
	src, err := os.ReadFile("chromeroots/SOURCE")
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(src), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			fields[k] = v
		}
	}
	for name, data := range map[string][]byte{"root_store.certs": chromeroots.Certs, "root_store.textproto": chromeroots.Textproto} {
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != fields[name+".sha256"] {
			t.Errorf("%s: SHA-256 %s, SOURCE pins %s", name, got, fields[name+".sha256"])
		}
	}
	s, err := LoadChrome(chromeroots.Certs, chromeroots.Textproto)
	if err != nil {
		t.Fatal(err)
	}
	if fields["version_major"] != strconv.Itoa(s.Version) || len(fields["commit"]) != 40 {
		t.Errorf("SOURCE version %q commit %q; store version %d", fields["version_major"], fields["commit"], s.Version)
	}
}

// AddKnown keeps only CA certificates valid now; the bundle parser skips
// comments and blocks that are not certificates. A known intermediate then
// turns "incomplete" into "at risk".
func TestKnownIntermediates(t *testing.T) {
	far := now.AddDate(10, 0, 0)
	rk, ik, lk := key(t, "P-384"), key(t, "P-384"), key(t, "P-256")
	root := &ca{issue(t, "Root", rk, nil, true, far), rk}
	inter := &ca{issue(t, "Issuing CA", ik, root, true, far), ik}
	expired := issue(t, "Old CA", key(t, "P-384"), root, true, now.AddDate(0, 0, -1))
	leaf := issue(t, "shop.example.com", lk, inter, false, now.AddDate(0, 6, 0), "shop.example.com")

	var bundle bytes.Buffer
	bundle.WriteString("# comment\n")
	pem.Encode(&bundle, &pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	for _, c := range []*x509.Certificate{inter.cert, expired, leaf} {
		pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	certs, err := ParseCertificatesPEM(bundle.Bytes())
	if err != nil || len(certs) != 3 {
		t.Fatalf("parsed %d: %v", len(certs), err)
	}
	if _, err := ParseCertificatesPEM([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")); err == nil {
		t.Fatal("a broken certificate was accepted")
	}

	s := NewStore("test", 1, []*x509.Certificate{root.cert}, nil)
	if a := s.Analyze("shop.example.com", []*x509.Certificate{leaf}, now, deadline); a.Verdict != Incomplete {
		t.Fatalf("without known intermediates: %v", a.Verdict)
	}
	if n := s.AddKnown(certs, now); n != 1 || s.Known != 1 {
		t.Fatalf("AddKnown kept %d, want 1 (the expired CA and the leaf are dropped)", n)
	}
	if a := s.Analyze("shop.example.com", []*x509.Certificate{leaf}, now, deadline); a.Verdict != AtRisk {
		t.Fatalf("with the intermediate known: %v (%s)", a.Verdict, a.Reason)
	}
}
