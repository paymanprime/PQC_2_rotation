package tokenkey

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// TestMLDSATokens makes real ML-DSA JWTs (Python's cryptography signs),
// publishes the keys in a key set with the Go template, verifies each
// token against the published key, and measures the tokens against the
// places they travel.
func TestMLDSATokens(t *testing.T) {
	if exec.Command("python3", "-I", "-c", "from cryptography.hazmat.primitives.asymmetric import mldsa").Run() != nil {
		t.Skip("python3 with ML-DSA not available")
	}
	set := []byte(`{"keys":[]}`)
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		out, err := exec.Command("python3", "-I", "testdata/jws_mldsa.py", "make", alg).Output()
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(string(out))
		pub, _ := hex.DecodeString(f[0])
		tok := f[1]
		k, err := MLDSAJWK(alg, "k-2027-"+alg, pub)
		if err != nil {
			t.Fatal(err)
		}
		if set, err = AddKey(set, k); err != nil {
			t.Fatal(err)
		}
		// Verify against the key as published: decode "pub" from the set.
		var js JWKS
		json.Unmarshal(set, &js)
		raw, _ := base64.RawURLEncoding.DecodeString(js.Keys[len(js.Keys)-1].Pub)
		v, _ := exec.Command("python3", "-I", "testdata/jws_mldsa.py", "verify", alg, hex.EncodeToString(raw), tok).Output()
		if strings.TrimSpace(string(v)) != "ok" {
			t.Fatalf("%s token does not verify against the published key", alg)
		}
		var fits []string
		for _, c := range Carriers {
			fits = append(fits, c.Name+": "+map[bool]string{true: "fits", false: "too large"}[c.Fits(len(tok))])
		}
		t.Logf("%s: token %d bytes (signature %d of them); JWK %d bytes; %s", alg, len(tok), SignatureChars(alg), len(must(json.Marshal(k))), strings.Join(fits, ", "))
		if judge("jwks.json", k).Status != "post-quantum" {
			t.Fatal("judgement")
		}
	}
	if _, err := MLDSAJWK("ML-DSA-65", "x", make([]byte, 1312)); err == nil {
		t.Fatal("accepted a key of the wrong length")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// TestMLDSAKeySetEntry makes the key-set entry for an ML-DSA public key
// from its PEM form (as the rotation form takes it), signs a token with the
// private key in Go and verifies it against that entry; the size estimate
// the rotation note uses agrees with the measured carriers.
func TestMLDSAKeySetEntry(t *testing.T) {
	for _, c := range []struct {
		p      mldsa.Parameters
		alg    string
		cookie bool
	}{{mldsa.MLDSA44(), "ML-DSA-44", true}, {mldsa.MLDSA65(), "ML-DSA-65", false}} {
		k, _ := mldsa.GenerateKey(c.p)
		der, _ := x509.MarshalPKIXPublicKey(k.PublicKey())
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			t.Fatal(err)
		}
		j, err := PublicJWK(pub, "2027-06")
		if err != nil || j.Kty != "AKP" || j.Alg != c.alg || j.Bits() == 0 {
			t.Fatalf("%s: %+v %v", c.alg, j, err)
		}
		enc := base64.RawURLEncoding
		input := enc.EncodeToString([]byte(`{"alg":"`+c.alg+`","kid":"2027-06","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(`{"sub":"alice","exp":4102444800}`))
		sig, _ := k.Sign(rand.Reader, []byte(input), &mldsa.Options{})
		claims, err := Verify(input+"."+enc.EncodeToString(sig), JWKS{Keys: []JWK{j}})
		if err != nil || claims["sub"] != "alice" {
			t.Fatalf("%s: %v %v", c.alg, claims, err)
		}
		if fits := Carriers[0].Fits(TokenBytes(c.alg)); fits != c.cookie {
			t.Errorf("%s: estimate %d bytes, cookie fits %v", c.alg, TokenBytes(c.alg), fits)
		}
	}
}
