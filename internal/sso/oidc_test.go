package sso

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// idp is a fake OpenID provider. tamper changes the next ID token.
type idp struct {
	ts       *httptest.Server
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
	kid      string
	mu       sync.Mutex
	codes    map[string]string // code -> PKCE challenge
	nonces   map[string]string // code -> nonce
	tamper   func(h, c map[string]any) (alg string, key any)
	jwksHits int
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newIdP(t *testing.T) *idp {
	p := &idp{kid: "k1", codes: map[string]string{}, nonces: map[string]string{}}
	p.rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	p.ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mux := http.NewServeMux()
	p.ts = httptest.NewTLSServer(mux)
	t.Cleanup(p.ts.Close)
	iss := p.ts.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize",
			"token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256", "ES256"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.jwksHits++
		kid := p.kid
		p.mu.Unlock()
		e := big.NewInt(int64(p.rsaKey.E)).Bytes()
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "RSA", "kid": kid, "use": "sig", "n": b64(p.rsaKey.N.Bytes()), "e": b64(e)},
			{"kty": "EC", "kid": "ec1", "use": "sig", "crv": "P-256", "x": b64(p.ecKey.X.FillBytes(make([]byte, 32))), "y": b64(p.ecKey.Y.FillBytes(make([]byte, 32)))},
		}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, secret, _ := r.BasicAuth()
		code := r.PostForm.Get("code")
		p.mu.Lock()
		ch, ok := p.codes[code]
		nonce := p.nonces[code]
		delete(p.codes, code)
		tamper := p.tamper
		kid := p.kid
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || id != "client-1" || secret != "s3cret" || b64(sum[:]) != ch {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		now := time.Now().Unix()
		h := map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"}
		c := map[string]any{"iss": iss, "sub": "u-77", "aud": "client-1", "exp": now + 300, "iat": now, "nonce": nonce,
			"email": "Dana@Acme.example", "email_verified": true}
		alg, key := "RS256", any(p.rsaKey)
		if tamper != nil {
			alg, key = tamper(h, c)
		}
		json.NewEncoder(w).Encode(map[string]string{"id_token": sign(h, c, alg, key), "token_type": "Bearer"})
	})
	return p
}

func sign(h, c map[string]any, alg string, key any) string {
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	in := b64(hb) + "." + b64(cb)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	switch alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), crypto.SHA256, d[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, key.(*ecdsa.PrivateKey), d[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "HS256":
		m := hmac.New(sha256.New, key.([]byte))
		m.Write([]byte(in))
		sig = m.Sum(nil)
	case "none":
		sig = nil
	}
	return in + "." + b64(sig)
}

// authorize plays the browser and the provider's login page.
func (p *idp) authorize(t *testing.T, authURL string) url.Values {
	u, _ := url.Parse(authURL)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
		t.Fatalf("authorization request lacks PKCE, nonce or state: %s", authURL)
	}
	code := b64([]byte(time.Now().String()))
	p.mu.Lock()
	p.codes[code], p.nonces[code] = q.Get("code_challenge"), q.Get("nonce")
	p.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {p.ts.URL}}
}

func TestOIDC(t *testing.T) {
	p := newIdP(t)
	conn := func() *Connection {
		return &Connection{Tenant: "t-acme", Issuer: p.ts.URL, ClientID: "client-1", ClientSecret: "s3cret",
			RedirectURL: "https://app.example/sso/callback", AllowedDomains: []string{"acme.example"}, HTTP: p.ts.Client()}
	}
	ctx := context.Background()
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub := func() []byte { b, _ := json.Marshal(p.rsaKey.PublicKey); return b }
	cases := []struct {
		name   string
		tamper func(h, c map[string]any) (string, any)
		query  func(q url.Values) url.Values
		want   error
	}{
		{"valid RS256", nil, nil, nil},
		{"valid ES256", func(h, c map[string]any) (string, any) { h["alg"], h["kid"] = "ES256", "ec1"; return "ES256", p.ecKey }, nil, nil},
		{"alg none", func(h, c map[string]any) (string, any) { h["alg"] = "none"; return "none", nil }, nil, ErrToken},
		{"HS256 keyed with the public key", func(h, c map[string]any) (string, any) { h["alg"] = "HS256"; return "HS256", pub() }, nil, ErrToken},
		{"signed by another key, same kid", func(h, c map[string]any) (string, any) { return "RS256", other }, nil, ErrToken},
		{"wrong audience", func(h, c map[string]any) (string, any) { c["aud"] = "client-2"; return "RS256", p.rsaKey }, nil, ErrToken},
		{"two audiences, no azp", func(h, c map[string]any) (string, any) {
			c["aud"] = []string{"client-1", "client-2"}
			return "RS256", p.rsaKey
		}, nil, ErrToken},
		{"expired", func(h, c map[string]any) (string, any) {
			c["exp"], c["iat"] = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-2*time.Hour).Unix()
			return "RS256", p.rsaKey
		}, nil, ErrToken},
		{"wrong nonce", func(h, c map[string]any) (string, any) { c["nonce"] = "replayed"; return "RS256", p.rsaKey }, nil, ErrToken},
		{"wrong issuer in token", func(h, c map[string]any) (string, any) { c["iss"] = "https://evil.example"; return "RS256", p.rsaKey }, nil, ErrIssuer},
		{"e-mail not verified", func(h, c map[string]any) (string, any) { c["email_verified"] = false; return "RS256", p.rsaKey }, nil, ErrDomain},
		{"domain of another company", func(h, c map[string]any) (string, any) {
			c["email"] = "eve@acme.example.evil"
			return "RS256", p.rsaKey
		}, nil, ErrDomain},
		{"state from another browser", nil, func(q url.Values) url.Values { q.Set("state", "forged"); return q }, ErrState},
		{"mix-up: callback iss of another provider", nil, func(q url.Values) url.Values { q.Set("iss", "https://other-idp.example"); return q }, ErrIssuer},
		{"code without the PKCE verifier's match", nil, func(q url.Values) url.Values { q.Set("code", "stolen"); return q }, ErrProvider},
	}
	for _, c := range cases {
		p.mu.Lock()
		p.tamper = c.tamper
		p.mu.Unlock()
		cn := conn()
		authURL, pending, err := cn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		q := p.authorize(t, authURL)
		if c.query != nil {
			q = c.query(q)
		}
		id, err := cn.Complete(ctx, &pending, q)
		t.Logf("%-42s %v", c.name, err)
		if c.want == nil && (err != nil || id.Subject != "u-77" || id.Email != "dana@acme.example") {
			t.Errorf("%s: %v %+v", c.name, err, id)
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		if c.want == nil {
			if _, err := cn.Complete(ctx, &pending, q); !errors.Is(err, ErrState) {
				t.Errorf("%s: callback replay accepted: %v", c.name, err)
			}
		}
	}
	// Key rotation: a new kid is fetched once; an unknown kid does not make
	// every login refetch the key set.
	p.mu.Lock()
	p.tamper, p.kid = nil, "k2"
	hits := p.jwksHits
	p.mu.Unlock()
	cn := conn()
	authURL, pending, _ := cn.Begin(ctx)
	if _, err := cn.Complete(ctx, &pending, p.authorize(t, authURL)); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.tamper = func(h, c map[string]any) (string, any) { h["kid"] = "k9"; return "RS256", p.rsaKey }
	p.mu.Unlock()
	for i := 0; i < 3; i++ {
		authURL, pending, _ = cn.Begin(ctx)
		if _, err := cn.Complete(ctx, &pending, p.authorize(t, authURL)); !errors.Is(err, ErrToken) {
			t.Fatal(err)
		}
	}
	t.Logf("key-set fetches: %d for the new kid, %d for three unknown kids", p.jwksHits-hits, 0)
	if p.jwksHits-hits != 1 {
		t.Fatalf("key set fetched %d times", p.jwksHits-hits)
	}
	if !strings.HasPrefix(p.ts.URL, "https://") {
		t.Fatal("test provider not https")
	}
}
