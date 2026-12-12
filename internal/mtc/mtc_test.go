package mtc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/pki"
)

func leaves(n int) []Hash {
	out := make([]Hash, n)
	for i := range out {
		out[i] = LeafHash([]byte(fmt.Sprintf("entry %d", i)))
	}
	return out
}

// TestSubtreeInclusionExhaustive checks the draft's evaluation algorithm
// against an independent construction (RFC 9162 tree hashing and paths)
// for every valid subtree of every tree up to 40 leaves and every entry in
// it, then checks that each kind of tampering is caught.
func TestSubtreeInclusionExhaustive(t *testing.T) {
	proofs, subtrees, tampered := 0, 0, 0
	for n := uint64(1); n <= 40; n++ {
		ls := leaves(int(n))
		for start := uint64(0); start < n; start++ {
			for end := start + 1; end <= n; end++ {
				if !ValidSubtree(start, end, n) {
					continue
				}
				subtrees++
				want := MTH(ls[start:end])
				for idx := start; idx < end; idx++ {
					p := InclusionProof(ls, start, end, idx)
					got, err := Evaluate(start, end, idx, ls[idx], p)
					if err != nil || got != want {
						t.Fatalf("n=%d [%d,%d) idx %d: %v", n, start, end, idx, err)
					}
					proofs++
					if len(p) > 0 {
						bad := append([]Hash{}, p...)
						bad[len(bad)/2][0] ^= 1
						if g, err := Evaluate(start, end, idx, ls[idx], bad); err == nil && g == want {
							t.Fatal("tampered proof accepted")
						}
						if _, err := Evaluate(start, end, idx, ls[idx], p[:len(p)-1]); err == nil {
							if g, _ := Evaluate(start, end, idx, ls[idx], p[:len(p)-1]); g == want {
								t.Fatal("short proof accepted")
							}
						}
						tampered += 2
					}
					if end-start > 1 {
						other := start + (idx-start+1)%(end-start)
						if g, _ := Evaluate(start, end, other, ls[idx], p); g == want {
							t.Fatalf("proof for %d accepted at index %d", idx, other)
						}
					}
				}
			}
		}
	}
	// Invalid subtrees are refused before any hashing.
	if _, err := Evaluate(2, 5, 3, Hash{}, nil); !errors.Is(err, ErrProof) || ValidSubtree(2, 5, 8) || !ValidSubtree(4, 6, 8) || !ValidSubtree(0, 7, 8) {
		t.Fatal("subtree validity")
	}
	t.Logf("%d subtrees, %d inclusion proofs verified; %d tampered or truncated proofs refused", subtrees, proofs, tampered)
}

// mtcCert builds an MTC-shaped certificate: a real TBSCertificate whose
// signature algorithm, and the outer one, are id-alg-mtcProof, and whose
// signature value is an MTCProof.
func mtcCert(t *testing.T, logNumber, index uint64, p Proof) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial := new(big.Int).Or(new(big.Int).Lsh(new(big.Int).SetUint64(logNumber), 48), new(big.Int).SetUint64(index))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "www.example"}, DNSNames: []string{"www.example"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(7 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	asn1.Unmarshal(der, &outer)
	// Replace the TBSCertificate's signature AlgorithmIdentifier (third
	// element after the explicit version).
	var elems []asn1.RawValue
	rest := outer.TBS.Bytes
	for len(rest) > 0 {
		var e asn1.RawValue
		rest, _ = asn1.Unmarshal(rest, &e)
		elems = append(elems, e)
	}
	algDER, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: OID})
	elems[2] = asn1.RawValue{FullBytes: algDER}
	var body []byte
	for _, e := range elems {
		body = append(body, e.FullBytes...)
	}
	tbs, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	out, err := asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, pkix.AlgorithmIdentifier{Algorithm: OID}, asn1.BitString{Bytes: p.Marshal(), BitLength: 8 * len(p.Marshal())}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReadMTC(t *testing.T) {
	ls := leaves(19)
	proof := Proof{Start: 16, End: 19, InclusionProof: InclusionProof(ls, 16, 19, 17),
		Signatures: []Cosignature{{[]byte{0x05, 0x01}, bytes.Repeat([]byte{7}, 2420)}, {[]byte{0x02}, bytes.Repeat([]byte{9}, 2420)}}}
	der := mtcCert(t, 3, 17, proof)
	c, ok, err := Read(der)
	if err != nil || !ok || c.LogNumber != 3 || c.Index != 17 || len(c.Proof.Signatures) != 2 || string(c.Proof.Signatures[0].CosignerID) != "\x02" {
		t.Fatalf("%+v %v %v", c, ok, err)
	}
	got, err := Evaluate(c.Proof.Start, c.Proof.End, c.Index, ls[17], c.Proof.InclusionProof)
	if err != nil || got != MTH(ls[16:19]) {
		t.Fatal(err)
	}
	// Go's parser keeps the certificate (unknown signature algorithm); the
	// inventory names it.
	x, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("MTC: %d bytes (proof %d, two ML-DSA-44-sized cosignatures); log %d entry %d in subtree [%d,%d); inventory says %q",
		len(der), len(proof.Marshal()), c.LogNumber, c.Index, c.Proof.Start, c.Proof.End, pki.CertSigAlg(x))
	if pki.CertSigAlg(x) != "MTC" {
		t.Fatal(pki.CertSigAlg(x))
	}
	if _, ok, _ := Read(mtcCert(t, 3, 21, proof)); ok {
		if _, _, err := Read(mtcCert(t, 3, 21, proof)); err == nil {
			t.Fatal("serial outside the subtree accepted")
		}
	}
	// Unsorted or duplicate cosigners are refused.
	b := proof.Marshal()
	dup := Proof{Start: 0, End: 1, Signatures: []Cosignature{{[]byte{1}, nil}, {[]byte{1}, nil}}}
	if _, err := ParseProof(dup.Marshal()); err == nil {
		t.Fatal("duplicate cosigner accepted")
	}
	if _, err := ParseProof(b[:len(b)-1]); err == nil {
		t.Fatal("truncated proof accepted")
	}
}

func FuzzParseProof(f *testing.F) {
	f.Add(Proof{Start: 0, End: 4, InclusionProof: leaves(2), Signatures: []Cosignature{{[]byte{1}, []byte("s")}}}.Marshal())
	f.Add([]byte{0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseProof(b)
		if err != nil {
			return
		}
		if !bytes.Equal(p.Marshal(), b) {
			t.Fatalf("accepted a non-canonical encoding")
		}
	})
}
