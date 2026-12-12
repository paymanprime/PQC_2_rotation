// Package tokenkey finds token-signing keys published as JSON Web Key Sets
// and plans their rotation so that no valid token is ever rejected.
//
// The schedule. Let C be the longest time a verifier may keep a cached key
// set, W the time the signers take to switch from the old key to the new
// one, L the longest token lifetime and S the largest clock skew a
// verifier tolerates. Publish the new key at t0, start switching signers
// at t1 = t0 + C, and remove the old key at t2 = t1 + W + L + S.
//
// Why it is safe. (a) A token signed with the new key is issued at some
// t >= t1. Any verifier's cache at time t reflects the key set as published
// at some s >= t - C >= t0, and the new key is published from t0 on, so it
// is cached. (b) A token signed with the old key is issued no later than
// t1 + W and accepted no later than t1 + W + L + S = t2. A verifier's cache
// at a time t <= t2 reflects publication at some s <= t <= t2, when the old
// key was still published. A stale cache only keeps the old key longer.
// Removing it before t2, or switching before t1, breaks (b) or (a);
// TestScheduleSimulation shows both failures and the schedule's safety.
package tokenkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Pub string `json:"pub,omitempty"` // AKP (ML-DSA, RFC 9964): the raw public key, base64url
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

// Bits is the RSA modulus size or the curve's size.
func (k JWK) Bits() int {
	switch k.Kty {
	case "RSA":
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return 0
		}
		return new(big.Int).SetBytes(n).BitLen()
	case "EC":
		return map[string]int{"P-256": 256, "P-384": 384, "P-521": 521}[k.Crv]
	case "OKP":
		return 255
	case "AKP":
		// ML-DSA has parameter sets, not key sizes: 44, 65 or 87.
		return map[string]int{"ML-DSA-44": 44, "ML-DSA-65": 65, "ML-DSA-87": 87}[k.Alg]
	}
	return 0
}

type Finding struct {
	File   string `json:"file"`
	Kid    string `json:"kid"`
	Alg    string `json:"alg"`
	Kty    string `json:"kty"`
	Bits   int    `json:"bits"`
	Status string `json:"status"` // weak, rotate-by-age, quantum-vulnerable
	Reason string `json:"reason"`
}

// Collect finds JWKS documents in a tree: JSON files with a "keys" array
// whose entries have "kty".
func Collect(root string) []Finding {
	var out []Finding
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || n == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".json") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 || !bytes.Contains(b, []byte(`"kty"`)) {
			return nil
		}
		var set JWKS
		if json.Unmarshal(b, &set) != nil || len(set.Keys) == 0 {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		for _, k := range set.Keys {
			out = append(out, judge(rel, k))
		}
		return nil
	})
	return out
}

func judge(file string, k JWK) Finding {
	f := Finding{File: file, Kid: k.Kid, Alg: k.Alg, Kty: k.Kty, Bits: k.Bits()}
	switch {
	case k.Kty == "RSA" && f.Bits < 2048:
		f.Status, f.Reason = "weak", fmt.Sprintf("RSA key of %d bits: below 2048, breakable classically at feasible cost", f.Bits)
	case k.Kty == "oct":
		f.Status, f.Reason = "weak", "a symmetric key published in a key set: anyone who can read it can sign"
	case k.Kty == "AKP" && strings.HasPrefix(k.Alg, "ML-DSA-"):
		f.Status, f.Reason = "post-quantum", "ML-DSA key (RFC 9964 AKP key type)"
	default:
		f.Status, f.Reason = "quantum-vulnerable", "classical signature key; rotate on schedule, post-quantum tokens wait for Stage 4"
	}
	return f
}

// Schedule is the three dates of a rotation.
type Schedule struct {
	Publish time.Time `json:"publish"`
	Switch  time.Time `json:"switch"`
	Remove  time.Time `json:"remove"`
}

func Plan(t0 time.Time, cacheMax, switchWindow, tokenLife, skew time.Duration) Schedule {
	t1 := t0.Add(cacheMax)
	return Schedule{Publish: t0, Switch: t1, Remove: t1.Add(switchWindow + tokenLife + skew)}
}

// AddKey returns the key set with the new public key appended, re-encoded
// with two-space indentation.
func AddKey(data []byte, k JWK) ([]byte, error) {
	var set JWKS
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}
	for _, x := range set.Keys {
		if x.Kid == k.Kid {
			return nil, fmt.Errorf("kid %q already published", k.Kid)
		}
	}
	set.Keys = append(set.Keys, k)
	b, err := json.MarshalIndent(set, "", "  ")
	return append(b, '\n'), err
}

func RemoveKey(data []byte, kid string) ([]byte, error) {
	var set JWKS
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}
	var keep []JWK
	for _, x := range set.Keys {
		if x.Kid != kid {
			keep = append(keep, x)
		}
	}
	if len(keep) == len(set.Keys) {
		return data, nil
	}
	if len(keep) == 0 {
		return nil, errors.New("refusing to remove the last key")
	}
	set.Keys = keep
	b, err := json.MarshalIndent(set, "", "  ")
	return append(b, '\n'), err
}

// PublicJWK encodes a public key.
func PublicJWK(pub crypto.PublicKey, kid string) (JWK, error) {
	enc := base64.RawURLEncoding
	switch p := pub.(type) {
	case *rsa.PublicKey:
		return JWK{Kty: "RSA", Kid: kid, Use: "sig", Alg: "RS256", N: enc.EncodeToString(p.N.Bytes()), E: enc.EncodeToString(big.NewInt(int64(p.E)).Bytes())}, nil
	case *ecdsa.PublicKey:
		size := (p.Curve.Params().BitSize + 7) / 8
		alg := map[int]string{256: "ES256", 384: "ES384"}[p.Curve.Params().BitSize]
		x, y := make([]byte, size), make([]byte, size)
		p.X.FillBytes(x)
		p.Y.FillBytes(y)
		return JWK{Kty: "EC", Kid: kid, Use: "sig", Alg: alg, Crv: p.Curve.Params().Name, X: enc.EncodeToString(x), Y: enc.EncodeToString(y)}, nil
	case *mldsa.PublicKey:
		alg := map[mldsa.Parameters]string{mldsa.MLDSA44(): "ML-DSA-44", mldsa.MLDSA65(): "ML-DSA-65", mldsa.MLDSA87(): "ML-DSA-87"}[p.Parameters()]
		return MLDSAJWK(alg, kid, p.Bytes())
	}
	return JWK{}, fmt.Errorf("unsupported key %T", pub)
}

// TokenBytes estimates a compact JWS's length for a signature algorithm:
// the header and claims are about 300 bytes of JSON before encoding.
func TokenBytes(alg string) int {
	if n := SignatureChars(alg); n > 0 {
		return base64.RawURLEncoding.EncodedLen(300) + 1 + n + 2
	}
	return 0
}

func (k JWK) public() (crypto.PublicKey, error) {
	enc := base64.RawURLEncoding
	switch k.Kty {
	case "RSA":
		n, err1 := enc.DecodeString(k.N)
		e, err2 := enc.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			return nil, errors.New("bad RSA key")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		c := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}[k.Crv]
		x, err1 := enc.DecodeString(k.X)
		y, err2 := enc.DecodeString(k.Y)
		if c == nil || err1 != nil || err2 != nil {
			return nil, errors.New("bad EC key")
		}
		return &ecdsa.PublicKey{Curve: c, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	case "AKP":
		params, ok := map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()}[k.Alg]
		raw, err := enc.DecodeString(k.Pub)
		if !ok || err != nil {
			return nil, errors.New("bad AKP key")
		}
		return mldsa.NewPublicKey(params, raw)
	}
	return nil, fmt.Errorf("unsupported kty %q", k.Kty)
}

// Verify checks a compact JWS (RS256, ES256 or ML-DSA) against a key set
// by kid.
// It is the reference verifier the lab compares library verifiers with.
func Verify(token string, set JWKS) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	enc := base64.RawURLEncoding
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var h struct{ Alg, Kid string }
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, err
	}
	var key *JWK
	for i := range set.Keys {
		if set.Keys[i].Kid == h.Kid {
			key = &set.Keys[i]
		}
	}
	if key == nil {
		return nil, fmt.Errorf("unknown kid %q", h.Kid)
	}
	if key.Alg != "" && key.Alg != h.Alg {
		return nil, fmt.Errorf("alg %s does not match key's %s", h.Alg, key.Alg)
	}
	pub, err := key.public()
	if err != nil {
		return nil, err
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch h.Alg {
	case "RS256":
		rp, ok := pub.(*rsa.PublicKey)
		if !ok || rsa.VerifyPKCS1v15(rp, crypto.SHA256, d[:], sig) != nil {
			return nil, errors.New("bad signature")
		}
	case "ES256":
		ep, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 || !ecdsa.Verify(ep, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, errors.New("bad signature")
		}
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		// Pure ML-DSA over the signing input itself, empty context (RFC 9964).
		mp, ok := pub.(*mldsa.PublicKey)
		if !ok || key.Kty != "AKP" || mldsa.Verify(mp, []byte(parts[0]+"."+parts[1]), sig, nil) != nil {
			return nil, errors.New("bad signature")
		}
	default:
		return nil, fmt.Errorf("alg %q not accepted", h.Alg)
	}
	pb, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	return claims, json.Unmarshal(pb, &claims)
}
