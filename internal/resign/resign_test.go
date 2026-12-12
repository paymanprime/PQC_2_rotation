package resign

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type pySigner struct{ key string }

func (p pySigner) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	cmd := exec.Command("python3", "-I", "testdata/mldsa.py", "sign", p.key)
	cmd.Stdin = bytes.NewReader(msg)
	return cmd.Output()
}

type pyVerifier struct{ pub, dir string }

func (p pyVerifier) Verify(pae, sig []byte) error {
	f := filepath.Join(p.dir, fmt.Sprintf("sig-%x", sha256.Sum256(sig)))
	os.WriteFile(f, sig, 0o600)
	cmd := exec.Command("python3", "-I", "testdata/mldsa.py", "verify", p.pub, f)
	cmd.Stdin = bytes.NewReader(pae)
	if cmd.Run() != nil {
		return errors.New("ml-dsa: bad signature")
	}
	return nil
}

// strict models a verifier that requires every signature in the envelope
// to verify under a key it knows (a common hand-written check).
func strict(env Envelope, keys []TrustedKey) bool {
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	pae := PAE(env.PayloadType, payload)
	for _, s := range env.Signatures {
		sig, _ := base64.StdEncoding.DecodeString(s.Sig)
		found := false
		for _, k := range keys {
			if k.KeyID == s.KeyID && k.V.Verify(pae, sig) == nil {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return len(env.Signatures) > 0
}

func TestVerifierMatrix(t *testing.T) {
	if exec.Command("python3", "-I", "-c", "from cryptography.hazmat.primitives.asymmetric import mldsa; import securesystemslib.dsse").Run() != nil {
		t.Skip("python3 with ML-DSA and securesystemslib not available")
	}
	ctx := context.Background()
	dir := t.TempDir()
	if out, err := exec.Command("python3", "-I", "testdata/mldsa.py", "keygen", dir).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	mlPEM, _ := os.ReadFile(filepath.Join(dir, "mldsa.pem"))
	blk, _ := pem.Decode(mlPEM)
	mlID := SPKIKeyID(blk.Bytes)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSigner := ECDSASigner{ec}
	mlSigner := MLDSASigner{mlID, pySigner{filepath.Join(dir, "mldsa.key")}}
	spki, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	ecPEMPath := filepath.Join(dir, "ec.pem")
	os.WriteFile(ecPEMPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), 0o600)

	art := map[string]string{}
	for _, n := range []string{"app_1.4.2_linux_amd64.tar.gz", "app_1.4.2_darwin_arm64.tar.gz", "checksums.txt"} {
		s := sha256.Sum256([]byte(n))
		art[n] = hex.EncodeToString(s[:])
	}
	payload, err := Statement(art, map[string]any{"release": "v1.4.2", "original": "cosign keyless, ECDSA P-256", "by": "autopilot"})
	if err != nil {
		t.Fatal(err)
	}
	classical, _ := Sign(ctx, payload, ecSigner)
	dual, err := Sign(ctx, payload, ecSigner, mlSigner)
	if err != nil {
		t.Fatal(err)
	}
	pqOnly, _ := Sign(ctx, payload, mlSigner)
	stripped := dual
	stripped.Signatures = dual.Signatures[:1]
	corrupt := dual
	corrupt.Signatures = append([]Signature{}, dual.Signatures...)
	b, _ := base64.StdEncoding.DecodeString(corrupt.Signatures[1].Sig)
	b[100] ^= 1
	corrupt.Signatures[1].Sig = base64.StdEncoding.EncodeToString(b)
	noIDs := dual
	noIDs.Signatures = []Signature{{"", dual.Signatures[0].Sig}, {"", dual.Signatures[1].Sig}}
	swapped := dual // keyids swapped: the hint is wrong
	swapped.Signatures = []Signature{{mlID, dual.Signatures[0].Sig}, {ecSigner.KeyID(), dual.Signatures[1].Sig}}
	if _, err := Sign(ctx, payload, ecSigner, ecSigner); err == nil {
		t.Fatal("repeated keyid accepted by Sign")
	}

	keys := []TrustedKey{{ecSigner.KeyID(), ECDSAP256, ECDSAVerifier{&ec.PublicKey}}, {mlID, MLDSA65, pyVerifier{filepath.Join(dir, "mldsa.pem"), dir}}}
	classicalOnlyKeys := keys[:1]
	sslib := func(env Envelope) bool {
		f := filepath.Join(dir, "env.json")
		j, _ := json.Marshal(env)
		os.WriteFile(f, j, 0o600)
		out, _ := exec.Command("python3", "-I", "testdata/sslib_verify.py", f, ecPEMPath, ecSigner.KeyID()).CombinedOutput()
		t.Logf("  securesystemslib: %s", strings.TrimSpace(string(out)))
		return strings.HasPrefix(string(out), "ACCEPT")
	}
	goPolicy := func(req []string) func(Envelope) bool {
		return func(env Envelope) bool {
			p, _, err := Policy{keys, req}.Verify(env)
			if err == nil {
				if s, err := Subjects(p); err != nil || len(s) != 3 {
					t.Fatal("subjects", err)
				}
			}
			return err == nil
		}
	}
	envs := []struct {
		name string
		env  Envelope
	}{{"classical", classical}, {"dual", dual}, {"dual, ML-DSA stripped", stripped}, {"dual, ML-DSA corrupted", corrupt},
		{"dual, keyids empty", noIDs}, {"dual, keyids swapped", swapped}, {"ML-DSA only", pqOnly}}
	verifiers := []struct {
		name string
		f    func(Envelope) bool
		want string // one char per envelope, in order: A accept, R reject
	}{
		{"autopilot, phase classical/dual", goPolicy(PhaseDual), "AAAAAAR"},
		{"autopilot, phase both", goPolicy(PhaseBoth), "RARRAAR"},
		{"autopilot, phase PQ-only", goPolicy(PhasePQ), "RARRAAA"},
		{"securesystemslib 1.3.1, ECDSA key, threshold 1", sslib, "AAAARRR"},
		{"strict: every signature must verify (ECDSA key only)", func(e Envelope) bool { return strict(e, classicalOnlyKeys) }, "ARARRRR"},
	}
	var rows []string
	for _, v := range verifiers {
		got := ""
		for _, e := range envs {
			if v.f(e.env) {
				got += "A"
			} else {
				got += "R"
			}
		}
		rows = append(rows, fmt.Sprintf("%-52s %s", v.name, got))
		if got != v.want {
			t.Errorf("%s: got %s want %s", v.name, got, v.want)
		}
	}
	t.Logf("columns: %v", func() (n []string) {
		for _, e := range envs {
			n = append(n, e.name)
		}
		return
	}())
	for _, r := range rows {
		t.Log(r)
	}
	j, _ := json.Marshal(dual)
	t.Logf("sizes: payload %d B; ECDSA sig %d B; ML-DSA-65 sig %d B; dual envelope %d B (classical %d B)",
		len(payload), len(must(base64.StdEncoding.DecodeString(dual.Signatures[0].Sig))), len(must(base64.StdEncoding.DecodeString(dual.Signatures[1].Sig))),
		len(j), len(must(json.Marshal(classical))))
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestStatementRefusesBadDigests(t *testing.T) {
	if _, err := Statement(map[string]string{"a": "abc"}, nil); err == nil {
		t.Fatal("short digest accepted")
	}
	if _, err := Statement(nil, nil); err == nil {
		t.Fatal("empty statement accepted")
	}
	if _, _, err := (Policy{}).Verify(Envelope{PayloadType: PayloadType}); !errors.Is(err, ErrPolicy) {
		t.Fatal("empty policy accepted")
	}
}
