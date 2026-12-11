package tokenkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	mrand "math/rand/v2"
	"testing"
	"time"
)

func TestCollect(t *testing.T) {
	fs := Collect("testdata/repo")
	if len(fs) != 3 || fs[0].Status != "weak" || fs[0].Bits != 1024 || fs[1].Bits != 2048 || fs[2].Kty != "EC" || fs[2].Bits != 256 {
		t.Fatalf("%+v", fs)
	}
}

func sign(t *testing.T, key crypto.Signer, alg, kid string, claims map[string]any) string {
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	c, _ := json.Marshal(claims)
	in := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	switch k := key.(type) {
	case *rsa.PrivateKey:
		sig, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
	case *ecdsa.PrivateKey:
		r, s, _ := ecdsa.Sign(rand.Reader, k, d[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	return in + "." + enc.EncodeToString(sig)
}

// TestRotationEdits: publish the new key beside the old, tokens from both
// verify; remove the old, its tokens stop verifying.
func TestRotationEdits(t *testing.T) {
	old, _ := rsa.GenerateKey(rand.Reader, 2048)
	nw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oldJ, _ := PublicJWK(&old.PublicKey, "k-2024")
	newJ, _ := PublicJWK(&nw.PublicKey, "k-2027")
	set0, _ := json.Marshal(JWKS{Keys: []JWK{oldJ}})
	set1, err := AddKey(set0, newJ)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddKey(set1, newJ); err == nil {
		t.Fatal("kid added twice")
	}
	var s1 JWKS
	json.Unmarshal(set1, &s1)
	tOld := sign(t, old, "RS256", "k-2024", map[string]any{"sub": "a"})
	tNew := sign(t, nw, "ES256", "k-2027", map[string]any{"sub": "b"})
	if _, err := Verify(tOld, s1); err != nil {
		t.Fatal(err)
	}
	if c, err := Verify(tNew, s1); err != nil || c["sub"] != "b" {
		t.Fatal(err)
	}
	// A token whose header claims a different algorithm than the key's.
	if _, err := Verify(sign(t, old, "RS256", "k-2027", nil), s1); err == nil {
		t.Fatal("alg confusion accepted")
	}
	set2, _ := RemoveKey(set1, "k-2024")
	var s2 JWKS
	json.Unmarshal(set2, &s2)
	if _, err := Verify(tOld, s2); err == nil {
		t.Fatal("old key still accepted after removal")
	}
	if _, err := RemoveKey(set2, "k-2027"); err == nil {
		t.Fatal("removed the last key")
	}
}

// simulate runs signers and verifiers minute by minute. Verifiers refresh
// their cached key set every C at a random phase; signers switch at random
// times in [switchAt, switchAt+W]; tokens live up to L and are presented at
// random times while valid (plus skew S). It returns rejected valid tokens.
func simulate(r *mrand.Rand, publish, switchAt, remove time.Duration, C, W, L, S time.Duration) int {
	const verifiers, signers = 40, 8
	minute := time.Minute
	horizon := remove + L + S + 2*time.Hour
	published := func(kid string, at time.Duration) bool {
		if kid == "new" {
			return at >= publish
		}
		return at < remove
	}
	phase := make([]time.Duration, verifiers)
	for i := range phase {
		phase[i] = time.Duration(r.Int64N(int64(C/minute))) * minute
	}
	cachedAt := func(v int, at time.Duration) time.Duration { // last refresh at or before `at`
		if at < phase[v] {
			return phase[v] - C // refreshed before the new key was published
		}
		return phase[v] + (at-phase[v])/C*C
	}
	switches := make([]time.Duration, signers)
	for i := range switches {
		switches[i] = switchAt + time.Duration(r.Int64N(int64(W/minute)+1))*minute
	}
	rejected := 0
	for at := time.Duration(0); at < horizon; at += 2 * minute {
		s := r.IntN(signers)
		kid := "old"
		if at >= switches[s] {
			kid = "new"
		}
		life := time.Duration(1+r.Int64N(int64(L/minute))) * minute
		// Each token is presented on issue, at a random time while valid,
		// and at the last moment the verifier's skew allows.
		for _, present := range []time.Duration{at, at + time.Duration(r.Int64N(int64((life+S)/minute)+1))*minute, at + life + S} {
			if v := r.IntN(verifiers); !published(kid, cachedAt(v, present)) {
				rejected++
			}
		}
	}
	return rejected
}

func TestScheduleSimulation(t *testing.T) {
	C, W, L, S := 6*time.Hour, 2*time.Hour, 12*time.Hour, 5*time.Minute
	t0 := time.Date(2027, 4, 1, 9, 0, 0, 0, time.UTC)
	p := Plan(t0, C, W, L, S)
	t.Logf("plan: publish %s, switch %s, remove %s", p.Publish.Format("2 Jan 15:04"), p.Switch.Format("2 Jan 15:04"), p.Remove.Format("2 Jan 15:04"))
	sw, rm := p.Switch.Sub(t0), p.Remove.Sub(t0)
	r := mrand.New(mrand.NewPCG(1, 2))
	var safe, early, hasty int
	for i := 0; i < 300; i++ {
		safe += simulate(r, 0, sw, rm, C, W, L, S)
		early += simulate(r, 0, sw, rm-3*time.Hour, C, W, L, S)
		hasty += simulate(r, 0, sw-4*time.Hour, rm, C, W, L, S)
	}
	t.Logf("rejected valid tokens over 300 runs: schedule %d; old key removed 3 h early %d; signers switched 4 h early %d", safe, early, hasty)
	if safe != 0 || early == 0 || hasty == 0 {
		t.Fatal("schedule simulation")
	}
}
