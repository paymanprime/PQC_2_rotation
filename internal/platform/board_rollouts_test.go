package platform

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/cbom"
	"github.com/paymanprime/rotation_pqc/internal/runner"
)

// TestBoardRollouts drives the Rollouts pages as a person would: start a
// canary from a change's page, watch it decide, judge the decision, start
// both rotations, refuse an early step, and download the CBOM. Another
// tenant sees none of it.
func TestBoardRollouts(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	CanaryPoll, CanaryPatience = time.Hour, 2*time.Hour
	t.Cleanup(func() { CanaryPoll, CanaryPatience = 15*time.Second, 4*time.Minute })
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	e.gh.PushHuman("acme/infra", "main", "auth/jwks.json", `{"keys": [{"kty": "RSA", "kid": "old", "n": "`+base64.RawURLEncoding.EncodeToString(weak.N.Bytes())+`", "e": "AQAB"}]}`)
	e.gh.PushHuman("acme/infra", "main", "ssh/sshd_config", sshdConfig)
	e.gh.UserInsts[501] = []int64{7, 8}
	e.hook("installation", "d-2", installation(8, "globex", 80, "web"))
	ta, ch := e.openNginxChange()
	tb, _ := e.db.InstallationTenant(ctx, 8)
	l := logs{t.TempDir()}
	for _, n := range []string{"c-access.log", "c-error.log", "b-access.log", "b-error.log", "auth.log"} {
		l.add(n, "")
	}
	e.db.RunnerEnrolled(ctx, ta, "runner-web", "1", time.Now().Add(time.Hour))
	fr := &fakeRunner{id: "runner-web", tenant: ta, st: RunnerStore{DB: e.db}, r: &runner.Runner{Allow: runner.Allow{Logs: []string{l.dir + "/*"}}}}

	browser, resp := e.signIn(501)
	resp.Body.Close()
	base := e.srv.URL + "/t/" + ta + "/"
	code, page := get(t, browser, base+"f/"+ch.FindingID)
	if code != 200 || !strings.Contains(page, "Start the canary") {
		t.Fatalf("finding page: %d\n%s", code, page)
	}
	csrf := reCSRF.FindStringSubmatch(page)[1]
	form := url.Values{"csrf": {csrf}, "step": {"web-1 of pool web"}, "format": {TapFormat}, "later": {"pool web\r\n"},
		"canary_runner": {"runner-web"}, "canary_access": {l.path("c-access.log")}, "canary_error": {l.path("c-error.log")},
		"control_runner": {"runner-web"}, "control_access": {l.path("b-access.log")}, "control_error": {l.path("b-error.log")}}
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("format", "$remote_addr")
	if code, _, page := post(t, browser, base+"c/"+ch.ID+"/canary", bad); code != 400 || !strings.Contains(page, "$ssl_curve") {
		t.Fatalf("bad format: %d %s", code, page)
	}
	if code, _, _ := post(t, browser, e.srv.URL+"/t/"+tb+"/c/"+ch.ID+"/canary", form); code != 404 {
		t.Fatalf("canary through another tenant: %d", code)
	}
	code, where, page := post(t, browser, base+"c/"+ch.ID+"/canary", form)
	if code != 200 || !strings.Contains(where, "/canary/") || !strings.Contains(page, "marking") {
		t.Fatalf("start: %d %s\n%s", code, where, page)
	}
	id := where[strings.LastIndex(where, "/")+1:]
	e.stepWindows(fr, func(int) {
		l.add("c-access.log", access(100, "X25519MLKEM768", "Go-http-client/1.1"))
		l.add("c-error.log", failures(10))
		l.add("b-access.log", access(100, "X25519MLKEM768", "Go-http-client/1.1")+access(10, "P-256", "curl/8.5.0"))
	}, 10)
	_, page = get(t, browser, base+"canary/"+id)
	for _, want := range []string{"rolled-back", "Was this decision right?", "<td>openssl-clients</td>", "web-1 of pool web"} {
		if !strings.Contains(page, want) {
			t.Fatalf("canary page lacks %q:\n%s", want, page)
		}
	}
	ds, _ := e.db.CanaryDecisions(ctx, ta, id)
	code, _, page = post(t, browser, base+"decision/"+ds[0].ID+"/judge", url.Values{"csrf": {csrf}, "judged": {"right"}, "canary": {id}})
	if code != 200 || !strings.Contains(page, "Judged <b>right</b> by alice") {
		t.Fatalf("judge: %d\n%s", code, page)
	}
	if code, page := get(t, browser, e.srv.URL+"/t/"+tb+"/canary/"+id); code != 404 {
		t.Fatalf("globex sees acme's canary: %d %s", code, page)
	}

	// A load-balancer canary reads connection logs instead of a runner.
	conn, _ := e.db.AddAWSConnection(ctx, ta, "arn:aws:iam::111122223333:role/autopilot-read", "eu-west-1")
	_, page = get(t, browser, base+"f/"+ch.FindingID)
	if !strings.Contains(page, "s3:ListBucket") || !strings.Contains(page, conn.RoleARN) {
		t.Fatalf("finding page lacks the connection-log option:\n%s", page)
	}
	albForm := url.Values{"csrf": {csrf}, "step": {"listener 8443"}, "alb_connection": {conn.ID}, "alb_region": {"eu-west-1"},
		"alb_bucket": {"acme-alb-logs"}, "alb_prefix": {"conn/"}, "alb_canary_port": {"443"}, "alb_control_port": {"443"}}
	if code, _, page := post(t, browser, base+"c/"+ch.ID+"/canary", albForm); code != 400 || !strings.Contains(page, "must differ") {
		t.Fatalf("same ports: %d %s", code, page)
	}
	albForm.Set("alb_canary_port", "8443")
	code, where, page = post(t, browser, base+"c/"+ch.ID+"/canary", albForm)
	if code != 200 || !strings.Contains(page, "connection logs <code>s3://acme-alb-logs/conn/</code>, listener 8443") {
		t.Fatalf("load-balancer canary: %d %s\n%s", code, where, page)
	}
	e.p.StopCanary(ctx, ta, where[strings.LastIndex(where, "/")+1:], "alice")

	// Rotations.
	code, page = get(t, browser, base+"rollouts")
	if code != 200 || !strings.Contains(page, "Rotate an SSH host key") || !strings.Contains(page, "rolled-back") {
		t.Fatalf("rollouts: %d\n%s", code, page)
	}
	code, where, page = post(t, browser, base+"rotations/hostkey", url.Values{"csrf": {csrf}, "repo": {"acme/infra"}, "config": {"ssh/sshd_config"},
		"old_key": {"/etc/ssh/ssh_host_ecdsa_key"}, "new_key": {"/etc/ssh/ssh_host_ed25519_key"}, "new_type": {"ssh-ed25519"},
		"runner": {"runner-web"}, "log": {l.path("auth.log")}})
	if code != 200 || !strings.Contains(where, "/rotation/") {
		t.Fatalf("host key: %d %s\n%s", code, where, page)
	}
	e.runAll()
	_, page = get(t, browser, where)
	if !strings.Contains(page, "Create the new key on the server and merge") || !strings.Contains(page, "stage 1: pull request") {
		t.Fatalf("host-key page:\n%s", page)
	}
	hk := where[strings.LastIndex(where, "/")+1:]
	if code, _, page := post(t, browser, base+"rotation/"+hk+"/confirm", url.Values{"csrf": {csrf}}); code != 400 || !strings.Contains(page, "merge the stage 1 pull request") {
		t.Fatalf("early confirm: %d %s", code, page)
	}
	nk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&nk.PublicKey)
	tok := url.Values{"csrf": {csrf}, "repo": {"acme/infra"}, "file": {"auth/jwks.json"}, "old_kid": {"old"}, "new_kid": {"2027-04"},
		"public_key": {string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}, "c": {"6h"}, "w": {"2h"}, "l": {"1d"}, "s": {"five"}}
	if code, _, page := post(t, browser, base+"rotations/token", tok); code != 400 || !strings.Contains(page, "S is not a duration") {
		t.Fatalf("bad duration: %d %s", code, page)
	}
	tok.Set("s", "5m")
	code, where, page = post(t, browser, base+"rotations/token", tok)
	if code != 200 || !strings.Contains(page, "<dt>C, W, L, S</dt><dd>6h0m0s, 2h0m0s, 24h0m0s, 5m0s</dd>") {
		t.Fatalf("token: %d %s\n%s", code, where, page)
	}
	if code, _ := get(t, browser, e.srv.URL+"/t/"+tb+"/rotation/"+hk); code != 404 {
		t.Fatalf("globex sees acme's rotation: %d", code)
	}
	code, _, page = post(t, browser, base+"deploykeys/check", url.Values{"csrf": {csrf}})
	if code != 200 || !strings.Contains(page, "administration permission") {
		t.Fatalf("deploy keys: %d\n%s", code, page)
	}

	// The CBOM holds the tenant's certificates, key exchange and token keys.
	code, body := get(t, browser, base+"cbom.json")
	var bom cbom.BOM
	if code != 200 || json.Unmarshal([]byte(body), &bom) != nil || bom.SpecVersion != "1.6" {
		t.Fatalf("cbom: %d %.300s", code, body)
	}
	kinds := map[string]int{}
	for _, c := range bom.Components {
		if c.Crypto != nil {
			kinds[c.Crypto.AssetType]++
		}
		if c.Name == "token signing key old" && c.Crypto.Related.Size != 1024 {
			t.Fatalf("token key: %+v", c.Crypto.Related)
		}
	}
	if kinds["certificate"] == 0 || kinds["protocol"] == 0 || kinds["algorithm"] == 0 || !strings.Contains(body, "token signing key old") {
		t.Fatalf("cbom components: %v", kinds)
	}
	if _, body := get(t, browser, e.srv.URL+"/t/"+tb+"/cbom.json"); strings.Contains(body, "acme/infra") {
		t.Fatal("globex's CBOM names acme's repository")
	}
	// The queue shows the weak token key as weak.
	_, page = get(t, browser, base)
	if !strings.Contains(page, `<span class="b bad">weak</span>`) {
		t.Fatalf("queue lacks the weak token key:\n%s", page)
	}
}
