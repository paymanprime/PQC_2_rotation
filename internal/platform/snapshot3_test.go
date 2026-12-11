package platform

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/runner"
	"github.com/paymanprime/rotation_pqc/internal/tokenkey"
)

// TestBoardSnapshotsStage3 writes the Stage 3 pages as HTML for the
// screenshots in docs/stage3.md: a canary that rolled back, a host-key
// rotation waiting for one client, a token-key rotation between t0 and
// t1, and the Rollouts page.
func TestBoardSnapshotsStage3(t *testing.T) {
	dir := os.Getenv("BOARD_SNAPSHOT_DIR")
	if dir == "" {
		t.Skip("BOARD_SNAPSHOT_DIR not set")
	}
	e := setup(t)
	ctx := context.Background()
	CanaryPoll, CanaryPatience = time.Hour, 2*time.Hour
	t.Cleanup(func() { CanaryPoll, CanaryPatience = 15*time.Second, 4*time.Minute })
	old, _ := rsa.GenerateKey(rand.Reader, 2048)
	e.gh.PushHuman("acme/infra", "main", "auth/jwks.json", `{"keys": [{"kty": "RSA", "kid": "2025-01", "alg": "RS256", "n": "`+base64.RawURLEncoding.EncodeToString(old.N.Bytes())+`", "e": "AQAB"}]}`)
	e.gh.PushHuman("acme/infra", "main", "ssh/sshd_config", sshdConfig)
	ta, ch := e.openNginxChange()
	browser, resp := e.signIn(501)
	resp.Body.Close()
	save := func(name, path string) {
		_, page := get(t, browser, e.srv.URL+path)
		os.WriteFile(filepath.Join(dir, name+".html"), []byte(page), 0o644)
	}
	l := logs{t.TempDir()}
	for _, n := range []string{"c-access.log", "c-error.log", "b-access.log", "b-error.log", "auth.log"} {
		l.add(n, "")
	}
	e.db.RunnerEnrolled(ctx, ta, "runner-web-1", "1", time.Now().Add(30*24*time.Hour))
	fr := &fakeRunner{id: "runner-web-1", tenant: ta, st: RunnerStore{DB: e.db}, r: &runner.Runner{Allow: runner.Allow{Logs: []string{l.dir + "/*"}}}}
	spec := DefaultCanary()
	spec.Steps = []CanaryStep{
		{Name: "web-1 of pool web",
			Canary:  CanaryArm{Runner: "runner-web-1", Access: l.path("c-access.log"), Error: l.path("c-error.log"), Format: TapFormat},
			Control: &CanaryArm{Runner: "runner-web-1", Access: l.path("b-access.log"), Error: l.path("b-error.log"), Format: TapFormat}},
		{Name: "pool web"},
	}
	id, err := e.p.StartCanary(ctx, ta, ch.ID, spec, "alice")
	if err != nil {
		t.Fatal(err)
	}
	e.stepWindows(fr, func(int) {
		l.add("c-access.log", access(180, "X25519MLKEM768", "Mozilla/5.0 Chrome/140")+access(40, "X25519MLKEM768", "Go-http-client/1.1"))
		l.add("c-error.log", failures(9))
		l.add("b-access.log", access(180, "X25519", "Mozilla/5.0 Chrome/140")+access(40, "X25519", "Go-http-client/1.1")+access(9, "P-256", "curl/8.5.0"))
	}, 20)
	save("s3-canary", "/t/"+ta+"/canary/"+id)

	// A host-key rotation at stage 2, one client outstanding.
	clk := e.clock(time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC))
	l.add("auth.log", accepted("2026-12-10T08:00:00+00:00", "deploy", "SHA256:Zm9yLWRlcGxveS1hdXRvbWF0aW9u")+
		accepted("2026-12-12T08:00:00+00:00", "ops", "SHA256:b3BzLWxhcHRvcC1rZXktMjAyNg")+
		accepted("2026-12-15T08:00:00+00:00", "backup", "SHA256:YmFja3VwLWpvYi1rZXk"))
	fr.r.Allow.Logs = []string{l.dir + "/*"}
	rid, _ := e.p.StartHostKeyRotation(ctx, ta, "acme/infra", HostKeySpec{Config: "ssh/sshd_config", OldKey: "/etc/ssh/ssh_host_ecdsa_key",
		NewKey: "/etc/ssh/ssh_host_ed25519_key", NewType: "ssh-ed25519", Runner: "runner-web-1", Log: l.path("auth.log")}, "alice")
	e.runAll()
	fr.drain(t)
	e.advance("rotation.stage")
	e.runAll()
	_, pl := e.rotation(ta, rid)
	e.merge("acme/infra", pl.PR)
	e.p.ConfirmRotation(ctx, ta, rid, "alice")
	clk.add(3 * time.Hour)
	l.add("auth.log", accepted("2026-12-17T10:00:00+00:00", "deploy", "SHA256:Zm9yLWRlcGxveS1hdXRvbWF0aW9u")+
		accepted("2026-12-17T11:00:00+00:00", "backup", "SHA256:YmFja3VwLWpvYi1rZXk"))
	e.advance("rotation.stage")
	e.runAll()
	fr.drain(t)
	e.advance("rotation.stage")
	e.runAll()
	save("s3-hostkey", "/t/"+ta+"/rotation/"+rid)

	// A token-key rotation published, before t1.
	nk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&nk.PublicKey)
	tid, err := e.p.StartTokenKeyRotation(ctx, ta, "acme/infra", TokenKeySpec{File: "auth/jwks.json", OldKid: "2025-01", New: tokenkey.JWK{Kid: "2027-04"},
		CacheMax: 6 * time.Hour, Switch: 2 * time.Hour, TokenLife: 12 * time.Hour, Skew: 5 * time.Minute},
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "alice")
	if err != nil {
		t.Fatal(err)
	}
	e.runAll()
	_, pl = e.rotation(ta, tid)
	e.merge("acme/infra", pl.PR)
	e.p.ConfirmRotation(ctx, ta, tid, "alice")
	clk.add(2 * time.Hour)
	save("s3-token", "/t/"+ta+"/rotation/"+tid)
	save("s3-rollouts", "/t/"+ta+"/rollouts")
	save("s3-queue", "/t/"+ta+"/")
}
