package platform

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/fakegl"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/pgtest"
	"github.com/paymanprime/rotation_pqc/internal/region"
	"github.com/paymanprime/rotation_pqc/internal/resign"
	"github.com/paymanprime/rotation_pqc/internal/schema"
	"github.com/paymanprime/rotation_pqc/internal/seal"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

func testKeys(t *testing.T) *seal.Keys {
	k := make([]byte, 32)
	rand.Read(k)
	keys, err := seal.Parse("k1:" + base64.StdEncoding.EncodeToString(k))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func (e *env) runKinds(kinds ...string) int {
	n := 0
	for i := 0; i < 100; i++ {
		ran, err := e.p.RunOnce(context.Background(), kinds)
		if err != nil {
			e.t.Fatal(err)
		}
		if !ran {
			return n
		}
		n++
	}
	return n
}

func csrfOf(t *testing.T, page string) string {
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no CSRF token on the page:\n%s", page)
	}
	return m[1]
}

// TestGitLabEndToEnd is the S5.2 path: connect a group with a token,
// discover its projects, register the webhooks, scan, open a merge
// request from the product's branch with a commit status, and close the
// change into evidence when GitLab reports the merge.
func TestGitLabEndToEnd(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	ta, _ := e.db.InstallationTenant(ctx, 7)
	e.p.Seal = testKeys(t)
	e.p.BaseURL = e.srv.URL
	gl := fakegl.NewTLS("glpat-acme")
	t.Cleanup(gl.Close)
	gl.TokenExpires = "2027-01-05" // within 30 days of the test clock
	gl.AddProject("acme/platform/edge", files(t, "../collect/testdata/repo", ""))
	gl.AddProject("acme/platform/empty-ci", map[string]string{".gitlab-ci.yml": "test:\n  script: [true]\n"})
	e.p.GitLabHTTP = func(ca string) (*http.Client, error) { return gl.TS.Client(), nil }

	browser, resp := e.signIn(501)
	resp.Body.Close()
	_, page := get(t, browser, e.srv.URL+"/t/"+ta+"/gitlab")
	csrf := csrfOf(t, page)
	for _, bad := range []url.Values{
		{"base_url": {"http://gitlab.example.com"}, "namespace": {"acme"}, "kind": {"group_token"}, "token": {"x"}},
		{"base_url": {"https://gitlab.com"}, "namespace": {"acme/../x"}, "kind": {"group_token"}, "token": {"x"}},
		{"base_url": {"https://gitlab.com"}, "namespace": {"acme"}, "kind": {"group_token"}, "token": {"x"}, "signing": {"not-whsec"}},
	} {
		bad.Set("csrf", csrf)
		if code, _, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/gitlab", bad); code != 400 {
			t.Fatalf("bad connection accepted: %v %d", bad, code)
		}
	}
	code, _, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/gitlab", url.Values{"csrf": {csrf}, "base_url": {gl.TS.URL + "/"},
		"namespace": {"acme/platform"}, "kind": {"group_token"}, "token": {"glpat-acme"}})
	if code != 200 {
		t.Fatalf("connect: %d", code)
	}
	cs, _ := e.db.GitLabConnections(ctx, ta)
	if len(cs) != 1 || cs[0].BaseURL != gl.TS.URL+"/api/v4" || strings.Contains(string(cs[0].TokenSealed), "glpat") {
		t.Fatalf("connection %+v", cs)
	}
	conn := cs[0]
	if e.runKinds("gitlab.connect") != 1 {
		t.Fatal("no connect job")
	}
	conn, _ = e.db.GitLabConnectionByID(ctx, ta, conn.ID)
	edge := gl.Projects["acme/platform/edge"]
	if conn.State != "connected" || conn.ExpiresAt == nil || len(edge.Hooks) != 1 || edge.Hooks[0].URL != e.srv.URL+"/gitlab/webhook/"+conn.ID || !edge.Hooks[0].VerifyTLS {
		t.Fatalf("after connect: %+v, hooks %+v", conn, edge.Hooks)
	}
	t.Logf("connection: %s (%s)", conn.State, conn.Note)
	_, page = get(t, browser, e.srv.URL+"/t/"+ta+"/gitlab")
	if !strings.Contains(page, "expires 5 Jan 2027") || !strings.Contains(page, "acme/platform/edge") {
		t.Fatalf("GitLab page lacks the expiry warning or the projects:\n%s", page)
	}

	if n := e.runKinds("gitlab.scan"); n != 2 {
		t.Fatalf("%d scans", n)
	}
	q, _ := e.db.Queue(ctx, ta)
	var gf store.Finding
	for _, f := range q {
		if f.Source == "gitlab" && f.Client == "certbot" && f.Status == "renewal-will-fail" {
			gf = f
		}
	}
	if gf.ID == "" || !strings.HasPrefix(gf.FID, fmt.Sprintf("p%d-", edge.ID)) {
		t.Fatalf("no GitLab certbot finding on the queue: %+v", q)
	}
	_, page = get(t, browser, e.srv.URL+"/t/"+ta+"/f/"+gf.ID)
	m := regexp.MustCompile(`action="../c/([^/]+)/pr"`).FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, "Open a merge request") || !strings.Contains(page, "GitLab acme/platform/edge/") {
		t.Fatalf("finding page:\n%s", page)
	}
	change := m[1]
	if code, _, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/c/"+change+"/pr", url.Values{"csrf": {csrf}}); code != 200 {
		t.Fatalf("request: %d", code)
	}
	if e.runKinds("mr.open") != 1 {
		t.Fatal("no mr.open job")
	}
	c, _ := e.db.ChangeByID(ctx, ta, change)
	if c.Status != "open" || c.PR != 1 || len(edge.MRs) != 1 || len(edge.Statuses) != 1 || edge.Statuses[0].State != "success" ||
		edge.MRs[0].Source != c.Branch || edge.MRs[0].Target != "main" || !strings.HasPrefix(c.Branch, fmt.Sprintf("autopilot/p%d-", edge.ID)) {
		t.Fatalf("merge request: %+v %+v %+v", c, edge.MRs, edge.Statuses)
	}
	if !strings.Contains(edge.Commits[edge.Branches[c.Branch]].Files["letsencrypt/renewal/api.example.com.conf"], "key_type = rsa") {
		t.Fatal("the branch does not hold the change")
	}
	_, page = get(t, browser, e.srv.URL+"/t/"+ta+"/f/"+gf.ID)
	if !strings.Contains(page, "/acme/platform/edge/-/merge_requests/1") || !strings.Contains(page, "!1") {
		t.Fatalf("merge request link missing:\n%s", page)
	}
	t.Logf("merge request: %s → %s, status %s %q", edge.MRs[0].Source, edge.MRs[0].Target, edge.Statuses[0].State, edge.Statuses[0].Description)

	// Webhooks: proof first, then deduplication, then the event.
	hookToken := edge.Hooks[0].Token
	deliver := func(id, token string, body any) (int, string) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", e.srv.URL+"/gitlab/webhook/"+id, strings.NewReader(string(b)))
		if token != "" {
			req.Header.Set("X-Gitlab-Token", token)
		}
		req.Header.Set("X-Gitlab-Event-UUID", fmt.Sprintf("u-%x", sha256.Sum256(b)))
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var sb strings.Builder
		buf := make([]byte, 512)
		n, _ := r.Body.Read(buf)
		sb.Write(buf[:n])
		r.Body.Close()
		return r.StatusCode, sb.String()
	}
	merged := map[string]any{"object_kind": "merge_request", "project": map[string]any{"id": edge.ID, "path_with_namespace": edge.Path},
		"object_attributes": map[string]any{"iid": 1, "source_branch": c.Branch, "target_branch": "main", "action": "merge", "state": "merged", "merge_commit_sha": "feedface"}}
	if code, _ := deliver(conn.ID, "", merged); code != 401 {
		t.Fatalf("unauthenticated delivery: %d", code)
	}
	if code, _ := deliver(conn.ID, "wrong", merged); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := deliver("00000000-0000-0000-0000-000000000000", hookToken, merged); code != 404 {
		t.Fatalf("unknown connection: %d", code)
	}
	if code, _ := deliver("not-a-uuid", hookToken, merged); code != 404 {
		t.Fatalf("malformed connection: %d", code)
	}
	if code, body := deliver(conn.ID, hookToken, merged); code != 200 || body != "ok\n" {
		t.Fatalf("merge event: %d %q", code, body)
	}
	if code, body := deliver(conn.ID, hookToken, merged); code != 200 || body != "duplicate\n" {
		t.Fatalf("redelivery: %d %q", code, body)
	}
	c, _ = e.db.ChangeByID(ctx, ta, change)
	if c.Status != "merged" {
		t.Fatalf("after merge: %s", c.Status)
	}
	if e.runKinds("evidence.close") != 1 {
		t.Fatal("no evidence job")
	}
	ev, err := e.db.EvidenceFor(ctx, ta, change)
	var rec struct {
		Repository  string `json:"repository"`
		MergeCommit string `json:"merge_commit"`
		PullRequest int    `json:"pull_request"`
	}
	json.Unmarshal(ev.Record, &rec)
	if err != nil || rec.MergeCommit != "feedface" || rec.Repository != "acme/platform/edge" || rec.PullRequest != 1 {
		t.Fatalf("evidence %v %s", err, ev.Record)
	}

	// A push to the default branch is scanned; one to another branch, or
	// from a project the connection does not reach, is not.
	after := gl.Push("acme/platform/edge", "main", map[string]string{"README.md": "edge\n"})
	push := func(ref string, pid int64) map[string]any {
		return map[string]any{"object_kind": "push", "ref": ref, "after": after,
			"project": map[string]any{"id": pid, "path_with_namespace": "acme/platform/edge", "default_branch": "main"}}
	}
	deliver(conn.ID, hookToken, push("refs/heads/feature", edge.ID))
	deliver(conn.ID, hookToken, push("refs/heads/main", 99999))
	deliver(conn.ID, hookToken, push("refs/heads/main", edge.ID))
	var scans int
	e.db.SQL.QueryRow(`SELECT count(*) FROM job WHERE kind = 'gitlab.scan' AND key = $1`, fmt.Sprintf("%d/%s", edge.ID, after)).Scan(&scans)
	var all int
	e.db.SQL.QueryRow(`SELECT count(*) FROM job WHERE kind = 'gitlab.scan' AND done_at IS NULL`).Scan(&all)
	if scans != 1 || all != 1 {
		t.Fatalf("push scans: %d (all pending %d)", scans, all)
	}

	// Removing the connection stops its webhooks.
	if code, _, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/gitlab/"+conn.ID+"/remove", url.Values{"csrf": {csrf}}); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if code, _ := deliver(conn.ID, hookToken, push("refs/heads/main", edge.ID)); code != 404 {
		t.Fatalf("delivery to a removed connection: %d", code)
	}
}

// idp is a fake OpenID provider for the board's sign-in.
type idp struct {
	ts     *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	codes  map[string][3]string // code -> challenge, nonce, email
	client string
	secret string
}

func newIdP(t *testing.T) *idp {
	p := &idp{codes: map[string][3]string{}, client: "autopilot", secret: "idp-secret"}
	p.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	p.ts = httptest.NewTLSServer(mux)
	t.Cleanup(p.ts.Close)
	iss := p.ts.URL
	b64 := base64.RawURLEncoding.EncodeToString
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig",
			"n": b64(p.key.N.Bytes()), "e": b64(big.NewInt(int64(p.key.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, secret, _ := r.BasicAuth()
		p.mu.Lock()
		c, ok := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || id != p.client || secret != p.secret || b64(sum[:]) != c[0] {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		now := time.Now().Unix()
		hb, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"})
		cb, _ := json.Marshal(map[string]any{"iss": iss, "sub": "sub-" + c[2], "aud": p.client, "exp": now + 300, "iat": now, "nonce": c[1],
			"email": c[2], "email_verified": true})
		in := b64(hb) + "." + b64(cb)
		d := sha256.Sum256([]byte(in))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, d[:])
		json.NewEncoder(w).Encode(map[string]string{"id_token": in + "." + b64(sig), "token_type": "Bearer"})
	})
	return p
}

// signIn runs the provider's sign-in for email in a fresh browser.
func (p *idp) signIn(t *testing.T, board, tenant, email string) (*http.Client, int) {
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Host == strings.TrimPrefix(p.ts.URL, "https://") && req.URL.Path == "/authorize" {
			q := req.URL.Query()
			code := fmt.Sprintf("code-%d", time.Now().UnixNano())
			p.mu.Lock()
			p.codes[code] = [3]string{q.Get("code_challenge"), q.Get("nonce"), email}
			p.mu.Unlock()
			return fmt.Errorf("redirect:%s?code=%s&state=%s&iss=%s", q.Get("redirect_uri"), code, url.QueryEscape(q.Get("state")), url.QueryEscape(p.ts.URL))
		}
		return nil
	}}
	_, err := browser.Get(board + "/sso/" + tenant + "/login")
	ue, ok := err.(*url.Error)
	if !ok {
		t.Fatalf("sign-in did not reach the provider: %v", err)
	}
	r, err := browser.Get(strings.TrimPrefix(ue.Err.Error(), "redirect:"))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return browser, r.StatusCode
}

// TestSingleSignOn is S5.3 on the board: a tenant connects its provider; a
// first sign-in is a viewer, who reads but cannot change anything; a
// member grants member rights; enforcement is turned on only from a
// sign-in through the provider, after which GitHub sign-in no longer opens
// the tenant; every change is an evidence record.
func TestSingleSignOn(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	ta, _ := e.db.InstallationTenant(ctx, 7)
	e.p.Seal = testKeys(t)
	p := newIdP(t)
	// The board under test reaches the provider with the test server's client.
	board := &Board{P: e.p, Key: []byte("session-key-0123456789"), Lifetime: 24 * time.Hour, SSOHTTP: p.ts.Client(),
		OAuth: ghapp.OAuth{ClientID: "Iv1.test", ClientSecret: "shh", WebBase: e.gh.TS.URL, APIBase: e.gh.TS.URL, HTTP: e.gh.TS.Client()}}
	e.srv.Config.Handler = board.Routes([][]byte{e.secret})
	board.BaseURL = e.srv.URL

	alice, resp := e.signIn(501)
	resp.Body.Close()
	_, page := get(t, alice, e.srv.URL+"/t/"+ta+"/access")
	csrf := csrfOf(t, page)
	if code, _, _ := post(t, alice, e.srv.URL+"/t/"+ta+"/access/sso", url.Values{"csrf": {csrf}, "issuer": {"http://idp.example"},
		"client_id": {"x"}, "client_secret": {"y"}, "domains": {"acme.example"}}); code != 400 {
		t.Fatalf("http issuer: %d", code)
	}
	if code, _, _ := post(t, alice, e.srv.URL+"/t/"+ta+"/access/sso", url.Values{"csrf": {csrf}, "issuer": {p.ts.URL},
		"client_id": {p.client}, "client_secret": {p.secret}, "domains": {"Acme.Example"}}); code != 200 {
		t.Fatalf("set provider: %d", code)
	}

	// A first sign-in joins as a viewer.
	dana, code := p.signIn(t, e.srv.URL, ta, "dana@acme.example")
	if code != 200 {
		t.Fatalf("sign-in: %d", code)
	}
	code, page = get(t, dana, e.srv.URL+"/t/"+ta+"/")
	if code != 200 || !strings.Contains(page, "dana@acme.example (viewer)") {
		t.Fatalf("viewer's queue: %d\n%s", code, page)
	}
	dcsrf := csrfOf(t, page)
	if code, _, _ := post(t, dana, e.srv.URL+"/t/"+ta+"/runners/token", url.Values{"csrf": {dcsrf}}); code != 403 {
		t.Fatalf("a viewer changed something: %d", code)
	}
	if _, code := p.signIn(t, e.srv.URL, ta, "mallory@evil.example"); code != 403 {
		t.Fatalf("a foreign domain signed in: %d", code)
	}
	// The callback is used once, by the browser that started the sign-in.
	jar, _ := cookiejar.New(nil)
	stranger := &http.Client{Jar: jar}
	if code, _ := get(t, stranger, e.srv.URL+"/sso/callback?code=x&state=y"); code != 400 {
		t.Fatalf("callback without a pending sign-in: %d", code)
	}
	if code, _ := get(t, stranger, e.srv.URL+"/sso/00000000-0000-0000-0000-000000000000/login"); code != 404 {
		t.Fatalf("login for a tenant without a provider: %d", code)
	}

	// Enforcement needs a sign-in through the provider.
	if code, _, _ := post(t, alice, e.srv.URL+"/t/"+ta+"/access/enforce", url.Values{"csrf": {csrf}, "on": {"1"}}); code != 403 {
		t.Fatalf("GitHub session enforced SSO: %d", code)
	}
	if code, _, _ := post(t, alice, e.srv.URL+"/t/"+ta+"/access/role", url.Values{"csrf": {csrf}, "issuer": {p.ts.URL},
		"subject": {"sub-dana@acme.example"}, "role": {"member"}}); code != 200 {
		t.Fatalf("grant: %d", code)
	}
	// The grant applies to dana's existing session at once.
	if _, page := get(t, dana, e.srv.URL+"/t/"+ta+"/"); strings.Contains(page, "(viewer)") {
		t.Fatal("the grant did not reach the open session")
	}
	if code, _, _ := post(t, dana, e.srv.URL+"/t/"+ta+"/access/enforce", url.Values{"csrf": {dcsrf}, "on": {"1"}}); code != 200 {
		t.Fatalf("enforce: %d", code)
	}
	if code, page := get(t, alice, e.srv.URL+"/t/"+ta+"/"); code != 403 || !strings.Contains(page, "/sso/"+ta+"/login") {
		t.Fatalf("GitHub session after enforcement: %d", code)
	}
	if _, resp := e.signIn(501); resp.StatusCode != 403 {
		t.Fatalf("GitHub sign-in after enforcement: %d", resp.StatusCode)
	}
	// Taking the role back applies at once too.
	if code, _, _ := post(t, dana, e.srv.URL+"/t/"+ta+"/access/role", url.Values{"csrf": {dcsrf}, "issuer": {p.ts.URL},
		"subject": {"sub-dana@acme.example"}, "role": {"viewer"}}); code != 200 {
		t.Fatalf("self-demotion: %d", code)
	}
	if code, _, _ := post(t, dana, e.srv.URL+"/t/"+ta+"/access/enforce", url.Values{"csrf": {dcsrf}, "on": {"0"}}); code != 403 {
		t.Fatalf("a demoted viewer changed enforcement: %d", code)
	}

	recs, _ := e.db.EvidenceWhere(ctx, ta, "sso/", "")
	var whats []string
	for _, r := range recs {
		var b struct {
			Body struct{ What string } `json:"body"`
		}
		json.Unmarshal(r.Line, &b)
		whats = append(whats, b.Body.What)
	}
	if len(recs) != 4 {
		t.Fatalf("access records: %v", whats)
	}
	t.Logf("access records: %v", whats)
}

// TestReleaseMatrixOnBoard is S5.9 on the board: a dual-signed release is
// accepted by every verifier phase that should accept it; one whose
// ML-DSA signature is corrupted raises an alert.
func TestReleaseMatrixOnBoard(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	ta, _ := e.db.InstallationTenant(ctx, 7)
	// With one region, a new installation and its tenant are still
	// recorded as this region's, for the day a second region is added.
	if r1, _ := e.db.Directory(ctx, "github:7"); r1 != "us" {
		t.Fatalf("installation not in the directory: %q", r1)
	}
	if r2, _ := e.db.Directory(ctx, "tenant:"+ta); r2 != "us" {
		t.Fatalf("tenant not in the directory: %q", r2)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	var pems []byte
	for _, pub := range []any{&ec.PublicKey, ml.PublicKey()} {
		der, _ := x509.MarshalPKIXPublicKey(pub)
		pems = append(pems, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	}
	keys, _ := resign.ParseTrustedKeys(pems)
	s := sha256.Sum256([]byte("agent"))
	payload, _ := resign.Statement(map[string]string{"agent_2.1.0_linux_amd64.tar.gz": hex.EncodeToString(s[:])}, map[string]any{"release": "v2.1.0"})
	env, err := resign.Sign(ctx, payload, resign.ECDSASigner{Key: ec}, resign.MLDSASigner{ID: keys[1].KeyID, S: mlSigner{ml}})
	if err != nil {
		t.Fatal(err)
	}
	bad := env
	bad.Signatures = append([]resign.Signature{}, env.Signatures...)
	sig, _ := base64.StdEncoding.DecodeString(bad.Signatures[1].Sig)
	sig[7] ^= 1
	bad.Signatures[1].Sig = base64.StdEncoding.EncodeToString(sig)

	browser, resp := e.signIn(501)
	resp.Body.Close()
	_, page := get(t, browser, e.srv.URL+"/t/"+ta+"/releases")
	csrf := csrfOf(t, page)
	submit := func(name string, env resign.Envelope) string {
		j, _ := json.Marshal(env)
		code, u, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/releases", url.Values{"csrf": {csrf}, "name": {name}, "envelope": {string(j)}, "keys": {string(pems)}})
		if code != 200 {
			t.Fatalf("submit %s: %d", name, code)
		}
		return u
	}
	if code, _, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/releases", url.Values{"csrf": {csrf}, "name": {"x"}, "envelope": {"{}"}, "keys": {string(pems)}}); code != 400 {
		t.Fatalf("empty envelope: %d", code)
	}
	good, corrupt := submit("agent v2.1.0", env), submit("agent v2.1.0 (tampered)", bad)
	if n := e.runKinds("resign.matrix"); n != 2 {
		t.Fatalf("%d matrix jobs", n)
	}
	_, page = get(t, browser, good)
	if strings.Contains(page, "card err") || strings.Count(page, "accepts") != 6 || !strings.Contains(page, "agent_2.1.0_linux_amd64.tar.gz") {
		t.Fatalf("dual-signed release:\n%s", page)
	}
	_, page = get(t, browser, corrupt)
	if !strings.Contains(page, "card err") || !strings.Contains(page, "verify under no trusted key") || strings.Count(page, "refuses") != 3 {
		t.Fatalf("tampered release:\n%s", page)
	}
	recs, _ := e.db.EvidenceWhere(ctx, ta, "resign/", "")
	if len(recs) != 2 || recs[0].Kind != "resign.matrix" {
		t.Fatalf("chain records: %+v", recs)
	}
}

type mlSigner struct{ k *mldsa.PrivateKey }

func (m mlSigner) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	return m.k.Sign(rand.Reader, msg, nil)
}

// TestTwoRegions is S5.6 with two deployments: events for an installation
// whose region is not yet known are held (503); the setup page records the
// region; the redelivery job tells the other region and asks GitHub to
// deliver the held events again; the US forwards the EU's events unread;
// the EU records its tenant; a browser at the wrong host is sent to the
// right one and an API client is refused.
func TestTwoRegions(t *testing.T) {
	us := setup(t)
	ctx := context.Background()
	euPG := pgtest.Start(t)
	if err := schema.SetRegion(ctx, euPG.Owner, "eu"); err != nil {
		t.Fatal(err)
	}
	if err := schema.SetRegion(ctx, euPG.Owner, "us"); err == nil {
		t.Fatal("a database changed region")
	}
	euDB := &store.DB{SQL: euPG.App}
	eu := &Platform{DB: euDB, Sandbox: InProcess{}, Blobs: &MemBlobs{}, Archive: 64 << 20, Now: us.p.Now}
	euBoard := &Board{P: eu, Key: []byte("eu-session-key-0123456789"), Lifetime: 8 * time.Hour, OAuth: ghapp.OAuth{ClientID: "Iv1.test", ClientSecret: "shh",
		WebBase: us.gh.TS.URL, APIBase: us.gh.TS.URL, HTTP: us.gh.TS.Client()}}
	euSrv := httptest.NewUnstartedServer(nil)
	euSrv.Start()
	t.Cleanup(euSrv.Close)
	// Stage 6: a dedicated cell is a peer too (its directory learns where
	// tenants are), but never offered to another customer's installation.
	var dedHeard []string
	dedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		dedHeard = append(dedHeard, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(dedSrv.Close)
	hosts := map[region.Region]string{region.US: us.srv.URL, region.EU: euSrv.URL, "ded-bigco": dedSrv.URL}
	dirKey := []byte("directory-key-shared-by-regions-0123")
	us.p.Region, eu.Region = region.Deployment{Here: region.US, Hosts: hosts}, region.Deployment{Here: region.EU, Hosts: hosts}
	us.p.Peers = &Peers{Key: dirKey, Here: region.US, Hosts: hosts, Client: http.DefaultClient}
	eu.Peers = &Peers{Key: dirKey, Here: region.EU, Hosts: hosts, Client: http.DefaultClient}
	// Rebuild the US handler now that it has regions; the EU's from the start.
	usBoard := &Board{P: us.p, Key: []byte("session-key-0123456789"), Lifetime: 8 * time.Hour, BaseURL: us.srv.URL,
		OAuth: ghapp.OAuth{ClientID: "Iv1.test", ClientSecret: "shh", WebBase: us.gh.TS.URL, APIBase: us.gh.TS.URL, HTTP: us.gh.TS.Client()}}
	us.srv.Config.Handler = usBoard.Routes([][]byte{us.secret})
	euBoard.BaseURL = euSrv.URL
	euSrv.Config.Handler = euBoard.Routes([][]byte{us.secret})

	// The first events of a new installation are held.
	if code := us.hook("installation", "d-eu-1", installation(7, "acme", 70, "infra")); code != 503 {
		t.Fatalf("event for an unknown installation: %d", code)
	}
	if code := us.hook("ping", "d-ping", map[string]any{"zen": "hi"}); code != 202 && code != 200 {
		t.Fatalf("App-level event: %d", code)
	}
	us.gh.Deliveries = []map[string]any{
		{"id": 3, "guid": "g-2", "delivered_at": "2026-12-16T23:59:00Z", "status_code": 503, "installation_id": 7, "event": "push"},
		{"id": 2, "guid": "g-1", "delivered_at": "2026-12-16T23:58:00Z", "status_code": 503, "installation_id": 7, "event": "installation"},
		{"id": 1, "guid": "g-0", "delivered_at": "2026-12-16T23:57:00Z", "status_code": 200, "installation_id": 8, "event": "push"},
	}

	// Alice installs the App and is sent to the setup URL.
	jar, _ := cookiejar.New(nil)
	alice := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if strings.Contains(req.URL.Path, "/login/oauth/authorize") {
			return fmt.Errorf("redirect:%s/callback?code=%s&state=%s", us.srv.URL, us.gh.NewCode(501), url.QueryEscape(req.URL.Query().Get("state")))
		}
		return nil
	}}
	_, err := alice.Get(us.srv.URL + "/github/setup?installation_id=7&setup_action=install")
	code, page := get(t, alice, strings.TrimPrefix(err.(*url.Error).Err.Error(), "redirect:"))
	tok := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(page)
	if code != 200 || tok == nil || !strings.Contains(page, "European Union") || strings.Contains(page, "ded-bigco") {
		t.Fatalf("region page: %d\n%s", code, page)
	}
	if code, _, _ := post(t, alice, us.srv.URL+"/github/setup", url.Values{"token": {tok[1]}, "region": {"ded-bigco"}}); code != 400 {
		t.Fatalf("an installation chose another customer's dedicated cell: %d", code)
	}
	if code, _, _ := post(t, alice, us.srv.URL+"/github/setup", url.Values{"token": {tok[1] + "x"}, "region": {"eu"}}); code != 403 {
		t.Fatalf("forged token: %d", code)
	}
	if code, _, body := post(t, alice, us.srv.URL+"/github/setup", url.Values{"token": {tok[1]}, "region": {"eu"}}); code != 200 || !strings.Contains(body, euSrv.URL+"/login") {
		t.Fatalf("choose: %d\n%s", code, body)
	}
	if r, _ := us.db.Directory(ctx, "github:7"); r != "eu" {
		t.Fatalf("US directory: %q", r)
	}
	// The redelivery job: the EU learns the installation; GitHub is asked
	// to deliver the held events again, once each.
	if us.runKinds("region.redeliver") != 1 {
		t.Fatal("no redelivery job")
	}
	if r, _ := euDB.Directory(ctx, "github:7"); r != "eu" {
		t.Fatalf("EU directory: %q", r)
	}
	if len(dedHeard) != 1 || !strings.Contains(dedHeard[0], `"github:7"`) {
		t.Fatalf("the dedicated cell's directory heard %v", dedHeard)
	}
	if fmt.Sprint(us.gh.Redelivered) != "[3 2]" {
		t.Fatalf("redelivered %v", us.gh.Redelivered)
	}

	// The redelivered event now goes to the EU, which verifies and stores
	// it; the US stores nothing.
	if code := us.hook("installation", "d-eu-1", installation(7, "acme", 70, "infra")); code != 202 {
		t.Fatalf("forwarded event: %d", code)
	}
	if _, err := us.db.InstallationTenant(ctx, 7); err != store.ErrNotFound {
		t.Fatalf("the US stored an EU installation: %v", err)
	}
	te, err := euDB.InstallationTenant(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := euDB.TenantRegion(ctx, te); r != "eu" {
		t.Fatalf("EU tenant region %q", r)
	}
	// A forged event is refused by the EU, not the forwarder.
	req, _ := http.NewRequest("POST", us.srv.URL+"/github/webhook", strings.NewReader(`{"installation":{"id":7}}`))
	req.Header.Set("X-Hub-Signature-256", "sha256=00")
	req.Header.Set("X-GitHub-Event", "push")
	req.Header.Set("X-GitHub-Delivery", "forged")
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 401 {
		t.Fatalf("forged forwarded event: %d", r.StatusCode)
	}
	// The EU tells the US where its tenant is.
	if eu.runKindsOn(t, "region.redeliver") != 1 {
		t.Fatal("no EU directory job")
	}
	if r, _ := us.db.Directory(ctx, "tenant:"+te); r != "eu" {
		t.Fatalf("US does not know the EU tenant: %q", r)
	}
	// The guard: a browser at the US host is sent to the EU host; an API
	// client is refused.
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, _ := noFollow.Get(us.srv.URL + "/t/" + te + "/f/x?y=1")
	if r.StatusCode != 307 || r.Header.Get("Location") != euSrv.URL+"/t/"+te+"/f/x?y=1" {
		t.Fatalf("browser at the wrong host: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r, _ = noFollow.PostForm(us.srv.URL+"/t/"+te+"/runners/token", url.Values{})
	if r.StatusCode != 421 {
		t.Fatalf("POST at the wrong host: %d", r.StatusCode)
	}
	// Alice signing in at the US is sent to the EU, where her tenant is.
	alice.Jar, _ = cookiejar.New(nil)
	alice.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.Contains(req.URL.Path, "/login/oauth/authorize") {
			return fmt.Errorf("redirect:%s/callback?code=%s&state=%s", us.srv.URL, us.gh.NewCode(501), url.QueryEscape(req.URL.Query().Get("state")))
		}
		return http.ErrUseLastResponse
	}
	_, err = alice.Get(us.srv.URL + "/login")
	r, _ = alice.Get(strings.TrimPrefix(err.(*url.Error).Err.Error(), "redirect:"))
	if r.StatusCode != 302 || r.Header.Get("Location") != euSrv.URL+"/login" {
		t.Fatalf("US sign-in for an EU tenant: %d %s", r.StatusCode, r.Header.Get("Location"))
	}

	// The internal directory endpoint takes signed records only, and the
	// first record stands.
	body := []byte(`{"key":"github:9","region":"eu"}`)
	ts := fmt.Sprint(time.Now().Unix())
	for _, c := range []struct {
		hdr  string
		body []byte
		want int
	}{
		{"", body, 401},
		{DirectorySign([]byte("wrong"), ts, body), body, 401},
		{DirectorySign(dirKey, fmt.Sprint(time.Now().Add(-time.Hour).Unix()), body), body, 401},
		{DirectorySign(dirKey, ts, []byte(`{"key":"aws:9","region":"eu"}`)), []byte(`{"key":"aws:9","region":"eu"}`), 400},
		{DirectorySign(dirKey, ts, body), body, 204},
		{DirectorySign(dirKey, ts, []byte(`{"key":"github:9","region":"us"}`)), []byte(`{"key":"github:9","region":"us"}`), 409},
	} {
		req, _ := http.NewRequest("POST", us.srv.URL+"/internal/directory", strings.NewReader(string(c.body)))
		if c.hdr != "" {
			req.Header.Set(DirectoryHeader, c.hdr)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil || r.StatusCode != c.want {
			t.Fatalf("directory %s: %v %d want %d", c.body, err, r.StatusCode, c.want)
		}
	}
}

func (p *Platform) runKindsOn(t *testing.T, kinds ...string) int {
	n := 0
	for i := 0; i < 20; i++ {
		ran, err := p.RunOnce(context.Background(), kinds)
		if err != nil {
			t.Fatal(err)
		}
		if !ran {
			return n
		}
		n++
	}
	return n
}
