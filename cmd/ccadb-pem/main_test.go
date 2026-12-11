package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
)

func cert(t *testing.T, name string, ca bool, notAfter time.Time) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: notAfter,
		BasicConstraintsValid: true, IsCA: ca,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestExtract(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	later := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	b := cert(t, "B Issuing CA", true, later)
	a := cert(t, "A Issuing CA", true, later)
	expired := cert(t, "Old CA", true, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	leaf := cert(t, "leaf.example.com", false, later)

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"CA Owner", "Certificate Name", "PEM Info"})
	for _, row := range [][]string{
		{"Owner", "B", "'" + string(b) + "'"},
		{"Owner", "A", "'" + string(a) + "'"},
		{"Owner", "A again", "'" + string(a) + "'"}, // duplicate
		{"Owner", "Old", "'" + string(expired) + "'"},
		{"Owner", "Leaf", "'" + string(leaf) + "'"},
		{"Owner", "Broken", "'-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----'"},
	} {
		w.Write(row)
	}
	w.Flush()

	certs, skipped := Extract(buf.Bytes(), now)
	if len(certs) != 2 || certs[0].Subject.CommonName != "A Issuing CA" || certs[1].Subject.CommonName != "B Issuing CA" {
		t.Fatalf("kept %d certificates: %v", len(certs), certs)
	}
	if skipped != 3 {
		t.Fatalf("skipped %d, want 3 (expired, leaf, unparsable)", skipped)
	}

	// The bundle round-trips through the loader the service uses, and the
	// store keeps both as known intermediates.
	bundle := Bundle(certs, now)
	back, err := chain.ParseCertificatesPEM(bundle)
	if err != nil || len(back) != 2 {
		t.Fatalf("round trip: %d, %v", len(back), err)
	}
	s := chain.NewStore("test", 1, nil, nil)
	if n := s.AddKnown(back, now); n != 2 || s.Known != 2 {
		t.Fatalf("AddKnown: %d", n)
	}
	// Output is stable: the same input gives the same bytes.
	again, _ := Extract(buf.Bytes(), now)
	if !bytes.Equal(Bundle(again, now), bundle) {
		t.Fatal("bundle is not deterministic")
	}
}

func TestExtractPlainText(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	pemText := cert(t, "Plain CA", true, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	certs, _ := Extract(append([]byte("not csv \"\n"), pemText...), now)
	if len(certs) != 1 {
		t.Fatalf("plain text: %d", len(certs))
	}
}
