// Package sso is single sign-on for customers' staff (S5.3): an OpenID
// Connect relying party using the authorization code flow with PKCE
// (S256), a nonce and a state bound to the browser, as RFC 9700 asks. ID
// tokens are verified here, with an algorithm allow-list tied to the key
// type, so "none" and algorithm-confusion tokens are refused whatever their
// header says. SAML is not implemented here: XML signature handling has a
// long record of signature-wrapping bypasses, so SAML connections go
// through a maintained library behind the same Identity type.
package sso

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Connection is one tenant's identity provider.
type Connection struct {
	Tenant         string
	Issuer         string // exact issuer identifier
	ClientID       string
	ClientSecret   string
	RedirectURL    string
	AllowedDomains []string // verified e-mail domains that may join the tenant
	HTTP           *http.Client
	Now            func() time.Time

	mu      sync.Mutex
	meta    *metadata
	keys    map[string]crypto.PublicKey
	fetched time.Time
}

type metadata struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	JWKS          string   `json:"jwks_uri"`
	Algs          []string `json:"id_token_signing_alg_values_supported"`
}

// Pending is kept server-side between redirect and callback, keyed by state.
type Pending struct {
	State, Nonce, Verifier string
	Created                time.Time
	used                   bool
}

// Identity is what a successful login proves.
type Identity struct {
	Tenant, Issuer, Subject, Email string
}

var (
	ErrState    = errors.New("sso: state missing, wrong, expired or already used")
	ErrIssuer   = errors.New("sso: issuer mismatch")
	ErrToken    = errors.New("sso: id token rejected")
	ErrDomain   = errors.New("sso: e-mail domain not allowed for this tenant")
	ErrProvider = errors.New("sso: provider error")
)

func (c *Connection) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func rnd() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (c *Connection) get(ctx context.Context, u string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%w: GET %s: %d", ErrProvider, u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func (c *Connection) discover(ctx context.Context) (*metadata, error) {
	c.mu.Lock()
	m := c.meta
	c.mu.Unlock()
	if m != nil {
		return m, nil
	}
	var md metadata
	if err := c.get(ctx, strings.TrimSuffix(c.Issuer, "/")+"/.well-known/openid-configuration", &md); err != nil {
		return nil, err
	}
	if md.Issuer != c.Issuer {
		return nil, fmt.Errorf("%w: discovery says %q", ErrIssuer, md.Issuer)
	}
	for _, u := range []string{md.Authorization, md.Token, md.JWKS} {
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" {
			return nil, fmt.Errorf("%w: endpoint %q is not https", ErrProvider, u)
		}
	}
	c.mu.Lock()
	c.meta = &md
	c.mu.Unlock()
	return &md, nil
}

// Begin starts a login: the caller stores Pending and redirects to the URL.
func (c *Connection) Begin(ctx context.Context) (string, Pending, error) {
	md, err := c.discover(ctx)
	if err != nil {
		return "", Pending{}, err
	}
	p := Pending{State: rnd(), Nonce: rnd(), Verifier: rnd(), Created: c.now()}
	ch := sha256.Sum256([]byte(p.Verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {c.ClientID}, "redirect_uri": {c.RedirectURL},
		"scope": {"openid email"}, "state": {p.State}, "nonce": {p.Nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"}}
	return md.Authorization + "?" + q.Encode(), p, nil
}

// Complete handles the callback. p is the Pending stored for this browser;
// it is marked used whatever the outcome, so a callback cannot be replayed.
func (c *Connection) Complete(ctx context.Context, p *Pending, query url.Values) (Identity, error) {
	if p == nil || p.used || p.State == "" || subtle.ConstantTimeCompare([]byte(p.State), []byte(query.Get("state"))) != 1 ||
		c.now().Sub(p.Created) > 10*time.Minute {
		return Identity{}, ErrState
	}
	p.used = true
	if e := query.Get("error"); e != "" {
		return Identity{}, fmt.Errorf("%w: %s", ErrProvider, e)
	}
	md, err := c.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	// RFC 9207: a provider that sends iss must send its own.
	if iss := query.Get("iss"); iss != "" && iss != md.Issuer {
		return Identity{}, fmt.Errorf("%w: callback iss %q", ErrIssuer, iss)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {query.Get("code")}, "redirect_uri": {c.RedirectURL}, "code_verifier": {p.Verifier}}
	req, _ := http.NewRequestWithContext(ctx, "POST", md.Token, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Identity{}, err
	}
	defer resp.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok)
	if resp.StatusCode != 200 || tok.IDToken == "" {
		return Identity{}, fmt.Errorf("%w: token endpoint %d %s", ErrProvider, resp.StatusCode, tok.Error)
	}
	claims, err := c.verify(ctx, md, tok.IDToken)
	if err != nil {
		return Identity{}, err
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(p.Nonce)) != 1 {
		return Identity{}, fmt.Errorf("%w: nonce", ErrToken)
	}
	if !claims.EmailVerified {
		return Identity{}, fmt.Errorf("%w: e-mail not verified by the provider", ErrDomain)
	}
	at := strings.LastIndexByte(claims.Email, '@')
	ok := false
	for _, d := range c.AllowedDomains {
		if at > 0 && strings.EqualFold(claims.Email[at+1:], d) {
			ok = true
		}
	}
	if !ok {
		return Identity{}, ErrDomain
	}
	return Identity{Tenant: c.Tenant, Issuer: claims.Iss, Subject: claims.Sub, Email: strings.ToLower(claims.Email)}, nil
}

type claims struct {
	Iss           string          `json:"iss"`
	Sub           string          `json:"sub"`
	Aud           json.RawMessage `json:"aud"`
	Azp           string          `json:"azp"`
	Exp, Iat      int64
	Nonce         string `json:"nonce"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

// verify checks the ID token's signature and the claims OpenID Connect
// Core section 3.1.3.7 requires.
func (c *Connection) verify(ctx context.Context, md *metadata, raw string) (claims, error) {
	var cl claims
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return cl, fmt.Errorf("%w: not a compact JWS", ErrToken)
	}
	var hdr struct {
		Alg, Kid string
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &hdr) != nil {
		return cl, fmt.Errorf("%w: header", ErrToken)
	}
	key, err := c.key(ctx, md, hdr.Kid)
	if err != nil {
		return cl, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return cl, fmt.Errorf("%w: signature encoding", ErrToken)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch k := key.(type) {
	case *rsa.PublicKey:
		if hdr.Alg != "RS256" || rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) != nil {
			return cl, fmt.Errorf("%w: signature (alg %q)", ErrToken, hdr.Alg)
		}
	case *ecdsa.PublicKey:
		if hdr.Alg != "ES256" || len(sig) != 64 ||
			!ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return cl, fmt.Errorf("%w: signature (alg %q)", ErrToken, hdr.Alg)
		}
	default:
		return cl, fmt.Errorf("%w: key type", ErrToken)
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(pb, &cl) != nil {
		return cl, fmt.Errorf("%w: payload", ErrToken)
	}
	if cl.Iss != md.Issuer {
		return cl, fmt.Errorf("%w: iss %q", ErrIssuer, cl.Iss)
	}
	var auds []string
	if json.Unmarshal(cl.Aud, &auds) != nil {
		var one string
		if json.Unmarshal(cl.Aud, &one) != nil {
			return cl, fmt.Errorf("%w: aud", ErrToken)
		}
		auds = []string{one}
	}
	found := false
	for _, a := range auds {
		found = found || a == c.ClientID
	}
	if !found || (len(auds) > 1 && cl.Azp != c.ClientID) || (cl.Azp != "" && cl.Azp != c.ClientID) {
		return cl, fmt.Errorf("%w: audience %v azp %q", ErrToken, auds, cl.Azp)
	}
	now, skew := c.now().Unix(), int64(60)
	if cl.Exp == 0 || now > cl.Exp+skew || cl.Iat > now+skew || now-cl.Iat > 600 {
		return cl, fmt.Errorf("%w: time (iat %d exp %d now %d)", ErrToken, cl.Iat, cl.Exp, now)
	}
	return cl, nil
}

// key finds a signing key by kid, refetching the key set once (and at most
// once a minute) when the kid is unknown, which is how providers rotate.
func (c *Connection) key(ctx context.Context, md *metadata, kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	k, ok := c.keys[kid]
	stale := c.now().Sub(c.fetched) > time.Minute
	c.mu.Unlock()
	if ok {
		return k, nil
	}
	if !stale && c.keys != nil {
		return nil, fmt.Errorf("%w: unknown kid %q", ErrToken, kid)
	}
	var set struct {
		Keys []struct {
			Kty, Kid, Use, Alg, N, E, Crv, X, Y string
		} `json:"keys"`
	}
	if err := c.get(ctx, md.JWKS, &set); err != nil {
		return nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for _, j := range set.Keys {
		if j.Use != "" && j.Use != "sig" {
			continue
		}
		b := func(s string) []byte { v, _ := base64.RawURLEncoding.DecodeString(s); return v }
		switch j.Kty {
		case "RSA":
			n, e := new(big.Int).SetBytes(b(j.N)), new(big.Int).SetBytes(b(j.E))
			if n.BitLen() >= 2048 && e.IsInt64() {
				keys[j.Kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
			}
		case "EC":
			if j.Crv == "P-256" {
				x, y := new(big.Int).SetBytes(b(j.X)), new(big.Int).SetBytes(b(j.Y))
				if elliptic.P256().IsOnCurve(x, y) {
					keys[j.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
				}
			}
		}
	}
	c.mu.Lock()
	c.keys, c.fetched = keys, c.now()
	c.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("%w: unknown kid %q", ErrToken, kid)
}
