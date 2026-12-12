package evidence

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Vectors from RFC 8785 (sections 3.2.2, 3.2.3 and appendix B).
func TestCanonicalVectors(t *testing.T) {
	cases := map[string]string{
		`{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}`:                                        `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		`{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`: "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		`[1e21, 1e20, -0, 0.000001, 1e-7, 9007199254740992, 5e-324, 1.7976931348623157e308]`:                                                                                                                         `[1e+21,100000000000000000000,0,0.000001,1e-7,9007199254740992,5e-324,1.7976931348623157e+308]`,
	}
	for in, want := range cases {
		got, err := Canonical([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("Canonical(%s)\n got %s %v\nwant %s", in, got, err, want)
		}
	}
	if _, err := Canonical([]byte(`[1e400]`)); err == nil {
		t.Error("accepted a number outside double range")
	}
}

// randomJSON builds values that stress the rules: non-BMP keys, control
// characters, doubles across the exponent range, integers near 2^53.
func randomJSON(r *mrand.Rand, depth int) any {
	switch k := r.IntN(8); {
	case depth > 3 || k < 3:
		switch r.IntN(5) {
		case 0:
			return math.Float64frombits(r.Uint64()&^(0x7ff<<52) | uint64(r.IntN(0x7fe)+1)<<52) // finite double, any exponent
		case 1:
			return float64(r.Int64N(1<<53) - 1<<52)
		case 2:
			return randomString(r)
		case 3:
			return r.IntN(2) == 0
		default:
			return nil
		}
	case k < 5:
		a := make([]any, r.IntN(4))
		for i := range a {
			a[i] = randomJSON(r, depth+1)
		}
		return a
	default:
		m := map[string]any{}
		for i := 0; i < r.IntN(5); i++ {
			m[randomString(r)] = randomJSON(r, depth+1)
		}
		return m
	}
}

func randomString(r *mrand.Rand) string {
	pool := []rune{'a', 'Z', '1', ' ', '"', '\\', '/', '\n', '\t', 0x01, 0x1f, 0x7f, 0x80, 0xe9, 0x2028, 0x20ac, 0xfb33, 0xfffd, 0x1f600, 0x10ffff}
	var b strings.Builder
	for i := 0; i < r.IntN(6); i++ {
		b.WriteRune(pool[r.IntN(len(pool))])
	}
	return b.String()
}

// TestCanonicalAgainstReference compares Canonical with an independent
// implementation (the rfc8785 Python package) on 3,000 random documents.
// The reference reads every number as a double, as JCS does; read as
// Python integers, those beyond 2^53 are refused by it (I-JSON range).
func TestCanonicalAgainstReference(t *testing.T) {
	if exec.Command("python3", "-I", "-c", "import rfc8785").Run() != nil {
		t.Skip("python3 with rfc8785 not available")
	}
	r := mrand.New(mrand.NewPCG(85, 1))
	var in bytes.Buffer
	var ours []string
	for i := 0; i < 3000; i++ {
		b, _ := json.Marshal(randomJSON(r, 0))
		in.Write(b)
		in.WriteByte('\n')
		c, err := Canonical(b)
		if err != nil {
			t.Fatal(err)
		}
		ours = append(ours, hex.EncodeToString(c))
	}
	cmd := exec.Command("python3", "-I", "testdata/jcs_ref.py")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	ref := strings.Split(strings.TrimSpace(string(out)), "\n")
	diff := 0
	for i := range ours {
		if ours[i] != ref[i] {
			if diff < 3 {
				a, _ := hex.DecodeString(ours[i])
				b, _ := hex.DecodeString(ref[i])
				t.Errorf("document %d:\n ours %s\n ref  %s", i, a, b)
			}
			diff++
		}
	}
	t.Logf("%d documents, %d differences from the reference", len(ours), diff)
}

type pySigner struct{ key string }

func (p pySigner) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	cmd := exec.Command("python3", "-I", "testdata/mldsa.py", "sign", p.key)
	cmd.Stdin = bytes.NewReader(msg)
	return cmd.Output()
}

func TestChain(t *testing.T) {
	if exec.Command("python3", "-I", "-c", "from cryptography.hazmat.primitives.asymmetric import mldsa").Run() != nil {
		t.Skip("python3 with ML-DSA not available")
	}
	dir := t.TempDir()
	if out, err := exec.Command("python3", "-I", "testdata/mldsa.py", "keygen", dir).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c := &Chain{Tenant: "t-acme"}
	t0 := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 25; i++ {
		c.Append([]string{"change.closed", "rotation.stage", "canary.decision"}[i%3], t0.Add(time.Duration(i)*time.Hour),
			map[string]any{"n": i, "host": fmt.Sprintf("svc-%d.example.com", i), "verdict": "pass", "ratio": 1.0 / float64(i+1)})
	}
	sh, err := SignHead(context.Background(), c.Head(t0.Add(30*time.Hour)), p384, pySigner{filepath.Join(dir, "mldsa.key")})
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	p384PEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	mlPEM, _ := os.ReadFile(filepath.Join(dir, "mldsa.pem"))
	// Python's cryptography signed; Go's crypto/mldsa verifies.
	_, mlPub, err := PublicKeys(p384PEM, mlPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(c.Lines, sh, &p384.PublicKey, mlPub); err != nil {
		t.Fatal(err)
	}
	bad := sh
	bad.MLDSA65 = append([]byte{}, sh.MLDSA65...)
	bad.MLDSA65[100] ^= 1
	if err := Verify(c.Lines, bad, &p384.PublicKey, mlPub); err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Fatalf("an altered ML-DSA signature: %v", err)
	}
	exp := filepath.Join(dir, "export")
	if err := Export(exp, c.Lines, sh, p384PEM, mlPEM, []byte(`{"bomFormat":"CycloneDX"}`)); err != nil {
		t.Fatal(err)
	}
	py := func() string {
		out, _ := exec.Command("python3", "-I", filepath.Join(exp, "verify.py"), exp).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	good := py()
	t.Logf("verify.py on the export: %s", strings.ReplaceAll(good, "\n", " | "))
	if !strings.Contains(good, "OK 25 records") {
		t.Fatal(good)
	}
	t.Logf("signature sizes: P-384 %d bytes, ML-DSA-65 %d bytes; canonical head %d bytes", len(sh.ECDSAP384), len(sh.MLDSA65), len(must(CanonicalValue(sh.Head))))

	// Attacks, each detected by both verifiers.
	type attack struct {
		name  string
		lines [][]byte
		head  SignedHead
	}
	edit := append([][]byte{}, c.Lines...)
	edit[11] = bytes.Replace(edit[11], []byte(`"verdict":"pass"`), []byte(`"verdict":"fail"`), 1)
	swap := append([][]byte{}, c.Lines...)
	swap[4], swap[5] = swap[5], swap[4]
	forged := sh
	forged.Head.Seq = 24
	attacks := []attack{
		{"one record edited", edit, sh},
		{"two records swapped", swap, sh},
		{"last record removed", c.Lines[:24], sh},
		{"last record removed, head edited to match", c.Lines[:24], forged},
	}
	for _, a := range attacks {
		goErr := Verify(a.lines, a.head, &p384.PublicKey, mlPub)
		os.RemoveAll(exp)
		Export(exp, a.lines, a.head, p384PEM, mlPEM, nil)
		pyOut := py()
		var ve *VerifyError
		t.Logf("%-44s Go: %v | verify.py: %s", a.name, goErr, pyOut)
		if !errors.As(goErr, &ve) || !strings.HasPrefix(pyOut, "FAIL") {
			t.Errorf("%s not detected", a.name)
		}
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// TestChainSignedInGo signs with Go's crypto/mldsa and checks the head
// with Python's cryptography through verify.py: the other direction of
// the cross-check.
func TestChainSignedInGo(t *testing.T) {
	if exec.Command("python3", "-I", "-c", "from cryptography.hazmat.primitives.asymmetric import mldsa").Run() != nil {
		t.Skip("python3 with ML-DSA not available")
	}
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c := &Chain{Tenant: "t-globex"}
	for i := 0; i < 3; i++ {
		c.Append("rotation.stage", time.Date(2027, 6, 2, i, 0, 0, 0, time.UTC), map[string]any{"stage": i + 1, "kind": "ssh-host-key"})
	}
	sh, err := SignHead(context.Background(), c.Head(time.Date(2027, 6, 3, 0, 10, 0, 0, time.UTC)), p384, LocalMLDSA{ml})
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(c.Lines, sh, &p384.PublicKey, ml.PublicKey()); err != nil {
		t.Fatal(err)
	}
	p1, _ := PublicPEM(&p384.PublicKey)
	p2, _ := PublicPEM(ml.PublicKey())
	exp := filepath.Join(t.TempDir(), "export")
	if err := Export(exp, c.Lines, sh, p1, p2, nil); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("python3", "-I", filepath.Join(exp, "verify.py"), exp).CombinedOutput()
	if !strings.Contains(string(out), "OK 3 records") {
		t.Fatalf("verify.py: %s", out)
	}
}
