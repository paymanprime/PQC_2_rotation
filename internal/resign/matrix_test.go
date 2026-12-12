package resign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"testing"
)

type goMLDSA struct{ k *mldsa.PrivateKey }

func (g goMLDSA) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	return g.k.Sign(rand.Reader, msg, nil)
}

// TestMatrixInGo is the verifier matrix the platform runs on a submitted
// release, with Go's own ML-DSA: the same envelopes as TestVerifierMatrix,
// and the same verdicts for the verifiers both model.
func TestMatrixInGo(t *testing.T) {
	ctx := context.Background()
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	var pems []byte
	for _, pub := range []any{&ec.PublicKey, ml.PublicKey()} {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		pems = append(pems, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	}
	keys, err := ParseTrustedKeys(append(pems, pems...)) // repeated keys are kept once
	if err != nil || len(keys) != 2 || keys[0].Alg != ECDSAP256 || keys[1].Alg != MLDSA65 {
		t.Fatalf("keys %+v %v", keys, err)
	}
	ecS := ECDSASigner{ec}
	mlS := MLDSASigner{keys[1].KeyID, goMLDSA{ml}}

	art := map[string]string{}
	for _, n := range []string{"agent_2.1.0_linux_amd64.tar.gz", "checksums.txt"} {
		s := sha256.Sum256([]byte(n))
		art[n] = hex.EncodeToString(s[:])
	}
	payload, _ := Statement(art, map[string]any{"release": "v2.1.0"})
	classical, _ := Sign(ctx, payload, ecS)
	dual, err := Sign(ctx, payload, ecS, mlS)
	if err != nil {
		t.Fatal(err)
	}
	pqOnly, _ := Sign(ctx, payload, mlS)
	stripped := dual
	stripped.Signatures = dual.Signatures[:1]
	corrupt := dual
	corrupt.Signatures = append([]Signature{}, dual.Signatures...)
	b, _ := base64.StdEncoding.DecodeString(corrupt.Signatures[1].Sig)
	b[100] ^= 1
	corrupt.Signatures[1].Sig = base64.StdEncoding.EncodeToString(b)
	noIDs := dual
	noIDs.Signatures = []Signature{{"", dual.Signatures[0].Sig}, {"", dual.Signatures[1].Sig}}
	swapped := dual
	swapped.Signatures = []Signature{{mlS.KeyID(), dual.Signatures[0].Sig}, {ecS.KeyID(), dual.Signatures[1].Sig}}
	envs := []Envelope{classical, dual, stripped, corrupt, noIDs, swapped, pqOnly}

	want := []string{"AAAAAAR", "AAAAAAR", "RARRAAR", "RARRAAA", "AAAARRR", "AAARRRA"}
	alerts := "---A---"
	got := make([]string, len(want))
	gotAlerts := ""
	for _, e := range envs {
		j, _ := json.Marshal(e)
		pe, err := ParseEnvelope(j)
		if err != nil {
			t.Fatal(err)
		}
		m := Check(pe, keys)
		if len(m.Rows) != len(want) {
			t.Fatalf("%d rows", len(m.Rows))
		}
		for i, r := range m.Rows {
			if r.Accept {
				got[i] += "A"
			} else {
				got[i] += "R"
			}
		}
		if m.Alert != "" {
			gotAlerts += "A"
		} else {
			gotAlerts += "-"
		}
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: got %s want %s", i, got[i], want[i])
		}
	}
	if gotAlerts != alerts {
		t.Errorf("alerts %s want %s", gotAlerts, alerts)
	}
	if s, err := GenericSubjects(dual); err != nil || len(s) != 2 {
		t.Fatal(s, err)
	}
	if _, err := ParseTrustedKeys([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")); err == nil {
		t.Fatal("a certificate was taken as a key")
	}
	if _, err := ParseEnvelope([]byte(`{"payload":""}`)); err == nil {
		t.Fatal("an empty envelope was accepted")
	}
}
