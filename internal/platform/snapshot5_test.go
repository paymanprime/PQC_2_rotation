package platform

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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/fakegl"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/resign"
)

// TestBoardSnapshotsStage5 writes the Stage 5 pages as HTML for the
// screenshots in docs/stage5.md: the GitLab page after a connection, the
// Access page with a provider and two people, and a release whose ML-DSA
// signature was tampered with.
func TestBoardSnapshotsStage5(t *testing.T) {
	dir := os.Getenv("BOARD_SNAPSHOT_DIR")
	if dir == "" {
		t.Skip("BOARD_SNAPSHOT_DIR not set")
	}
	e := setup(t)
	ctx := context.Background()
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	ta, _ := e.db.InstallationTenant(ctx, 7)
	e.p.Seal = testKeys(t)
	e.p.BaseURL = "https://app.example.com"
	gl := fakegl.NewTLS("glpat-acme")
	t.Cleanup(gl.Close)
	gl.TokenExpires = "2027-01-10"
	gl.AddProject("acme/platform/edge", files(t, "../collect/testdata/repo", ""))
	gl.AddProject("acme/platform/api", files(t, "../kex/testdata/repo/nginx", "nginx/"))
	gl.AddProject("acme/platform/docs", map[string]string{"README.md": "docs\n"})
	e.p.GitLabHTTP = func(string) (*http.Client, error) { return gl.TS.Client(), nil }
	p := newIdP(t)
	board := &Board{P: e.p, Key: []byte("session-key-0123456789"), Lifetime: 8 * time.Hour, SSOHTTP: p.ts.Client(),
		OAuth: ghapp.OAuth{ClientID: "Iv1.test", ClientSecret: "shh", WebBase: e.gh.TS.URL, APIBase: e.gh.TS.URL, HTTP: e.gh.TS.Client()}}
	e.srv.Config.Handler = board.Routes([][]byte{e.secret})
	board.BaseURL = e.srv.URL

	browser, resp := e.signIn(501)
	resp.Body.Close()
	_, page := get(t, browser, e.srv.URL+"/t/"+ta+"/gitlab")
	csrf := csrfOf(t, page)
	post(t, browser, e.srv.URL+"/t/"+ta+"/gitlab", url.Values{"csrf": {csrf}, "base_url": {gl.TS.URL},
		"namespace": {"acme/platform"}, "kind": {"group_token"}, "token": {"glpat-acme"}})
	e.runKinds("gitlab.connect")
	e.runKinds("gitlab.scan")
	post(t, browser, e.srv.URL+"/t/"+ta+"/access/sso", url.Values{"csrf": {csrf}, "issuer": {p.ts.URL},
		"client_id": {p.client}, "client_secret": {p.secret}, "domains": {"acme.example"}})
	dana, _ := p.signIn(t, e.srv.URL, ta, "dana@acme.example")
	p.signIn(t, e.srv.URL, ta, "lee@acme.example")
	post(t, browser, e.srv.URL+"/t/"+ta+"/access/role", url.Values{"csrf": {csrf}, "issuer": {p.ts.URL}, "subject": {"sub-dana@acme.example"}, "role": {"member"}})

	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	var pems []byte
	for _, pub := range []any{&ec.PublicKey, ml.PublicKey()} {
		der, _ := x509.MarshalPKIXPublicKey(pub)
		pems = append(pems, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	}
	keys, _ := resign.ParseTrustedKeys(pems)
	arts := map[string]string{}
	for _, n := range []string{"agent_2.1.0_linux_amd64.tar.gz", "agent_2.1.0_linux_arm64.tar.gz", "checksums.txt"} {
		s := sha256.Sum256([]byte(n))
		arts[n] = hex.EncodeToString(s[:])
	}
	payload, _ := resign.Statement(arts, map[string]any{"release": "v2.1.0"})
	env, _ := resign.Sign(ctx, payload, resign.ECDSASigner{Key: ec}, resign.MLDSASigner{ID: keys[1].KeyID, S: mlSigner{ml}})
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[1].Sig)
	sig[11] ^= 1
	env.Signatures[1].Sig = base64.StdEncoding.EncodeToString(sig)
	j, _ := json.Marshal(env)
	_, rel, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/releases", url.Values{"csrf": {csrf}, "name": {"agent v2.1.0"}, "envelope": {string(j)}, "keys": {string(pems)}})
	e.runKinds("resign.matrix")

	// Absolute links in the saved pages would point at the test server.
	host := regexp.MustCompile(regexp.QuoteMeta(e.srv.URL))
	save := func(c *http.Client, name, u string) {
		_, page := get(t, c, u)
		page = host.ReplaceAllString(page, "https://app.example.com")
		page = strings.ReplaceAll(page, p.ts.URL, "https://login.acme.example")
		page = strings.ReplaceAll(page, strings.TrimPrefix(gl.TS.URL, "https://"), "gitlab.acme.example")
		os.WriteFile(filepath.Join(dir, name+".html"), []byte(page), 0o644)
	}
	save(browser, "stage5-board-gitlab", e.srv.URL+"/t/"+ta+"/gitlab")
	save(dana, "stage5-board-access", e.srv.URL+"/t/"+ta+"/access")
	save(browser, "stage5-board-release", rel)
}
