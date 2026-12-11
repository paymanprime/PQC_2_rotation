package platform

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/fakegh"
	"github.com/paymanprime/rotation_pqc/internal/runner"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/tokenkey"
)

// clock lets a test move the platform's time.
type clock struct{ t time.Time }

func (c *clock) now() time.Time         { return c.t }
func (c *clock) add(d time.Duration)    { c.t = c.t.Add(d) }
func (e *env) clock(t time.Time) *clock { c := &clock{t}; e.p.Now = c.now; return c }
func (e *env) file(full, ref, p string) string {
	e.gh.Mu.Lock()
	defer e.gh.Mu.Unlock()
	r := e.gh.Repos[full]
	return r.Flatten(r.Ref(ref))[p]
}

// merge merges a pull request on the fake and delivers the webhook.
func (e *env) merge(full string, number int) {
	sha, head := e.gh.Merge(full, number)
	e.hook("pull_request", "merge-"+sha, map[string]any{"action": "closed", "installation": map[string]any{"id": 7},
		"pull_request": map[string]any{"number": number, "merged": true, "merge_commit_sha": sha, "head": map[string]any{"ref": head}}})
	e.runAll()
}

func (e *env) rotation(tenant, id string) (store.Rotation, rotationPlan) {
	r, pl, err := e.p.loadRotation(context.Background(), tenant, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return r, pl
}

func (e *env) installAcme() string {
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	e.runAll()
	ta, _ := e.db.InstallationTenant(context.Background(), 7)
	return ta
}

const sshdConfig = `Port 22
HostKey /etc/ssh/ssh_host_ecdsa_key
PermitRootLogin no

Match User backup
    ForceCommand internal-sftp
`

func accepted(at, user, fp string) string {
	return at + " bastion sshd[4242]: Accepted publickey for " + user + " from 10.0.0.9 port 50122 ssh2: ED25519 " + fp + "\n"
}

// TestHostKeyRotation runs the three stages of Section 8.1 with two
// clients: the removal is not opened while one known client has not
// connected since stage 1, and is opened, by itself, once it has.
func TestHostKeyRotation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	CanaryPoll = time.Hour
	t.Cleanup(func() { CanaryPoll = 15 * time.Second })
	e.gh.PushHuman("acme/infra", "main", "ssh/sshd_config", sshdConfig)
	ta := e.installAcme()
	clk := e.clock(time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC))
	l := logs{t.TempDir()}
	l.add("auth.log", accepted("2026-09-01T08:00:00+00:00", "deploy", "SHA256:old-ci-key")+ // older than 90 days before stage 1: not known
		accepted("2026-12-10T08:00:00+00:00", "deploy", "SHA256:aaaa")+
		accepted("2026-12-12T08:00:00+00:00", "ops", "SHA256:bbbb"))
	e.db.RunnerEnrolled(ctx, ta, "runner-ssh", "1", clk.t.Add(30*24*time.Hour))
	fr := &fakeRunner{id: "runner-ssh", tenant: ta, st: RunnerStore{DB: e.db}, r: &runner.Runner{Allow: runner.Allow{Logs: []string{l.dir + "/*"}}}}
	read := func() { // one hourly read: ask, the runner answers, collect
		e.advance("rotation.stage")
		e.runAll()
		fr.drain(t)
		e.advance("rotation.stage")
		e.runAll()
	}

	spec := HostKeySpec{Config: "ssh/sshd_config", OldKey: "/etc/ssh/ssh_host_ecdsa_key", NewKey: "/etc/ssh/ssh_host_ed25519_key", Runner: "runner-ssh", Log: l.path("auth.log")}
	if _, err := e.p.StartHostKeyRotation(ctx, ta, "acme/infra", HostKeySpec{Config: "ssh/sshd_config", OldKey: "a", NewKey: "a", Runner: "r", Log: "l"}, "alice"); err == nil {
		t.Fatal("a rotation to the same key was accepted")
	}
	id, err := e.p.StartHostKeyRotation(ctx, ta, "acme/infra", spec, "alice")
	if err != nil {
		t.Fatal(err)
	}
	e.runAll()
	fr.drain(t)
	e.advance("rotation.stage")
	e.runAll()
	r, pl := e.rotation(ta, id)
	if r.Stage != 1 || r.State != "waiting" || pl.PR != 1 || pl.Cursor == nil {
		t.Fatalf("after start: %+v %+v", r, pl)
	}
	cfg := e.file("acme/infra", pl.Branch, "ssh/sshd_config")
	if !strings.Contains(cfg, "HostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\nPermitRootLogin") {
		t.Fatalf("stage 1 config:\n%s", cfg)
	}
	if body := e.gh.Repos["acme/infra"].PRs[0].Body; !strings.Contains(body, "ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key") {
		t.Fatalf("stage 1 body: %s", body)
	}
	if err := e.p.ConfirmRotation(ctx, ta, id, "alice"); !errors.Is(err, ErrNotYet) {
		t.Fatalf("confirmed before merge: %v", err)
	}
	e.merge("acme/infra", 1)
	if err := e.p.ConfirmRotation(ctx, ta, id, "alice"); err != nil {
		t.Fatal(err)
	}

	// Client A connects after stage 1; client B does not.
	clk.add(2 * time.Hour)
	l.add("auth.log", accepted("2026-12-17T10:00:00+00:00", "deploy", "SHA256:aaaa"))
	read()
	r, pl = e.rotation(ta, id)
	if r.Stage != 2 || pl.Readiness == nil || pl.Readiness.Ready || pl.Readiness.Known != 2 || pl.Readiness.Updated != 1 ||
		strings.Join(pl.Readiness.Remaining, ",") != "ops SHA256:bbbb" {
		t.Fatalf("readiness with B outstanding: %+v %+v", r, pl.Readiness)
	}
	if n := len(e.gh.Repos["acme/infra"].PRs); n != 1 {
		t.Fatalf("removal opened before readiness: %d pull requests", n)
	}
	cs, _ := e.db.RotationClients(ctx, ta, id)
	if len(cs) != 3 {
		t.Fatalf("clients: %+v", cs)
	}

	// Client B connects: the next read finds every known client updated
	// and opens the removal.
	clk.add(time.Hour)
	l.add("auth.log", accepted("2026-12-17T11:30:00+00:00", "ops", "SHA256:bbbb"))
	read()
	e.runAll()
	r, pl = e.rotation(ta, id)
	if r.Stage != 3 || r.State != "waiting" || pl.PR != 2 || !pl.Readiness.Ready {
		t.Fatalf("after readiness: %+v %+v", r, pl)
	}
	cfg = e.file("acme/infra", pl.Branch, "ssh/sshd_config")
	if strings.Contains(cfg, "ssh_host_ecdsa_key") || !strings.Contains(cfg, "HostKey /etc/ssh/ssh_host_ed25519_key\nPermitRootLogin") {
		t.Fatalf("stage 3 config:\n%s", cfg)
	}
	if body := e.gh.Repos["acme/infra"].PRs[1].Body; !strings.Contains(body, "2 known clients, 2 seen since stage 1") || strings.Contains(body, "Forced") {
		t.Fatalf("stage 3 body: %s", body)
	}
	e.merge("acme/infra", 2)
	r, _ = e.rotation(ta, id)
	if r.State != "done" || len(r.Log) < 5 {
		t.Fatalf("after merge: %+v", r)
	}
	for _, ev := range r.Log {
		t.Logf("%s %s %s", ev.At.Format(time.RFC3339), ev.By, ev.Text)
	}
	// No log line was stored: only identities and times.
	var n int
	var jobs int
	err = e.pg.App.QueryRow(`SELECT count(*) FILTER (WHERE result::text LIKE '%Accepted%' OR payload::text LIKE '%Accepted%'), count(*) FILTER (WHERE result IS NOT NULL) FROM job`).Scan(&n, &jobs)
	if err != nil || n != 0 || jobs < 3 {
		t.Fatalf("%d of %d runner results hold log lines (%v)", n, jobs, err)
	}
	if n != 0 {
		t.Fatalf("%d jobs hold log lines", n)
	}
}

// TestHostKeyForced: forcing the removal lists the clients that will fail.
func TestHostKeyForced(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	CanaryPoll = time.Hour
	t.Cleanup(func() { CanaryPoll = 15 * time.Second })
	e.gh.PushHuman("acme/infra", "main", "ssh/sshd_config", sshdConfig)
	ta := e.installAcme()
	e.clock(time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC))
	l := logs{t.TempDir()}
	l.add("auth.log", accepted("2026-12-12T08:00:00+00:00", "ops", "SHA256:bbbb"))
	e.db.RunnerEnrolled(ctx, ta, "runner-ssh", "1", time.Now().Add(time.Hour))
	fr := &fakeRunner{id: "runner-ssh", tenant: ta, st: RunnerStore{DB: e.db}, r: &runner.Runner{Allow: runner.Allow{Logs: []string{l.dir + "/*"}}}}
	id, _ := e.p.StartHostKeyRotation(ctx, ta, "acme/infra", HostKeySpec{Config: "ssh/sshd_config", OldKey: "/etc/ssh/ssh_host_ecdsa_key",
		NewKey: "/etc/ssh/ssh_host_ed25519_key", Runner: "runner-ssh", Log: l.path("auth.log")}, "alice")
	e.runAll()
	fr.drain(t)
	e.advance("rotation.stage")
	e.runAll()
	e.merge("acme/infra", 1)
	e.p.ConfirmRotation(ctx, ta, id, "alice")
	e.advance("rotation.stage")
	e.runAll()
	fr.drain(t)
	e.advance("rotation.stage")
	e.runAll()
	if err := e.p.ForceRemoval(ctx, ta, id, "alice"); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	_, pl := e.rotation(ta, id)
	body := e.gh.Repos["acme/infra"].PRs[1].Body
	if pl.PR != 2 || !strings.Contains(body, "Forced before readiness") || !strings.Contains(body, "`ops SHA256:bbbb`") {
		t.Fatalf("forced removal: %d %s", pl.PR, body)
	}
}

const jwks = `{
  "keys": [
    {"kty": "RSA", "kid": "2025-01", "use": "sig", "alg": "RS256", "n": "%s", "e": "AQAB"}
  ]
}
`

// TestTokenKeyRotation follows the schedule of Section 9.2 with C = 6 h,
// W = 2 h, L = 12 h and S = 5 min: each step is refused before its time,
// and the removal opens by itself at t2.
func TestTokenKeyRotation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	old, _ := rsa.GenerateKey(rand.Reader, 2048)
	e.gh.PushHuman("acme/infra", "main", "auth/jwks.json", strings.Replace(jwks, "%s", base64.RawURLEncoding.EncodeToString(old.N.Bytes()), 1))
	e.gh.PushHuman("acme/infra", "main", "auth/signer.yaml", "signing:\n  kid: 2025-01\n  key: kms://alias/token-signer\n")
	ta := e.installAcme()
	t0 := time.Date(2027, 4, 1, 9, 0, 0, 0, time.UTC)
	clk := e.clock(t0.Add(-time.Hour))
	nk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&nk.PublicKey)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	spec := TokenKeySpec{File: "auth/jwks.json", OldKid: "2025-01", New: tokenkey.JWK{Kid: "2027-04"}, CacheMax: 6 * time.Hour,
		Switch: 2 * time.Hour, TokenLife: 12 * time.Hour, Skew: 5 * time.Minute, SignerFile: "auth/signer.yaml"}
	if _, err := e.p.StartTokenKeyRotation(ctx, ta, "acme/infra", spec, "not a key", "alice"); err == nil {
		t.Fatal("a non-key was accepted")
	}
	id, err := e.p.StartTokenKeyRotation(ctx, ta, "acme/infra", spec, pemKey, "alice")
	if err != nil {
		t.Fatal(err)
	}
	e.runAll()
	_, pl := e.rotation(ta, id)
	var set tokenkey.JWKS
	json.Unmarshal([]byte(e.file("acme/infra", pl.Branch, "auth/jwks.json")), &set)
	if len(set.Keys) != 2 || set.Keys[1].Kid != "2027-04" || set.Keys[1].Crv != "P-256" || set.Keys[1].X == "" {
		t.Fatalf("stage 1 key set: %+v", set)
	}
	e.merge("acme/infra", pl.PR)
	clk.t = t0
	if err := e.p.ConfirmRotation(ctx, ta, id, "alice"); err != nil { // published: t0
		t.Fatal(err)
	}
	r, pl := e.rotation(ta, id)
	if r.Stage != 2 || !pl.Schedule.Switch.Equal(t0.Add(6*time.Hour)) || !pl.Schedule.Remove.Equal(t0.Add(20*time.Hour+5*time.Minute)) {
		t.Fatalf("schedule: %+v", pl.Schedule)
	}
	clk.add(5 * time.Hour)
	if err := e.p.SwitchSigners(ctx, ta, id); !errors.Is(err, ErrNotYet) {
		t.Fatalf("switch opened before t1: %v", err)
	}
	if err := e.p.ConfirmRotation(ctx, ta, id, "alice"); !errors.Is(err, ErrNotYet) {
		t.Fatalf("switch confirmed before t1: %v", err)
	}
	clk.add(time.Hour) // t1
	if err := e.p.SwitchSigners(ctx, ta, id); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	_, pl = e.rotation(ta, id)
	if s := e.file("acme/infra", pl.Branch, "auth/signer.yaml"); !strings.Contains(s, "kid: 2027-04") {
		t.Fatalf("signer switch: %s", s)
	}
	e.merge("acme/infra", pl.PR)
	clk.add(3 * time.Hour) // the signers took 3 h, an hour more than W
	if err := e.p.ConfirmRotation(ctx, ta, id, "alice"); err != nil {
		t.Fatal(err)
	}
	r, pl = e.rotation(ta, id)
	// t2 moves from t1 + W + L + S to the switch's end + L + S.
	if want := t0.Add(9*time.Hour + 12*time.Hour + 5*time.Minute); r.Stage != 3 || !pl.RemoveAt().Equal(want) {
		t.Fatalf("remove at %v, want %v", pl.RemoveAt(), want)
	}
	clk.add(11 * time.Hour) // an hour before t2: the job, run early, opens nothing
	e.advance("rotation.stage")
	e.runAll()
	if _, pl = e.rotation(ta, id); pl.PR != 0 {
		t.Fatalf("removal opened before t2: #%d", pl.PR)
	}
	clk.add(time.Hour + 5*time.Minute)
	e.advance("rotation.stage")
	e.runAll()
	r, pl = e.rotation(ta, id)
	set = tokenkey.JWKS{}
	json.Unmarshal([]byte(e.file("acme/infra", pl.Branch, "auth/jwks.json")), &set)
	if r.Stage != 3 || pl.PR == 0 || len(set.Keys) != 1 || set.Keys[0].Kid != "2027-04" {
		t.Fatalf("removal: %+v %+v", pl, set)
	}
	e.merge("acme/infra", pl.PR)
	if r, _ = e.rotation(ta, id); r.State != "done" {
		t.Fatalf("after removal: %+v", r)
	}
}

// sshLine encodes an OpenSSH public key line.
func sshLine(pub any) string {
	var b []byte
	str := func(s []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	mpint := func(n *big.Int) {
		v := n.Bytes()
		if len(v) > 0 && v[0]&0x80 != 0 {
			v = append([]byte{0}, v...)
		}
		str(v)
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		str([]byte("ssh-rsa"))
		mpint(big.NewInt(int64(k.E)))
		mpint(k.N)
		return "ssh-rsa " + base64.StdEncoding.EncodeToString(b) + " ci@build"
	case ed25519.PublicKey:
		str([]byte("ssh-ed25519"))
		str(k)
		return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(b) + " ci@build"
	}
	return ""
}

// TestDeployKeyReplacement: without the administration permission the
// inventory is skipped; with it, a 1024-bit key with write access is
// replaced in three steps, and the old key is deleted only after the
// pipeline is confirmed.
func TestDeployKeyReplacement(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	ta := e.installAcme()
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	good, _, _ := ed25519.GenerateKey(rand.Reader)
	e.gh.Mu.Lock()
	e.gh.Repos["acme/infra"].DeployKeys = []fakegh.DeployKey{
		{ID: 11, Key: sshLine(&weak.PublicKey), Title: "ci (2019)", ReadOnly: false},
		{ID: 12, Key: sshLine(good), Title: "mirror", ReadOnly: true}}
	e.gh.Mu.Unlock()
	if err := e.p.CheckDeployKeys(ctx, ta); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	if ks, _ := e.db.DeployKeys(ctx, ta); len(ks) != 0 {
		t.Fatalf("inventory without the permission: %+v", ks)
	}
	e.gh.Mu.Lock()
	e.gh.Insts[7].Perms["administration"] = "write"
	e.gh.Mu.Unlock()
	e.p.Now = func() time.Time { return time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC) } // a new inventory key
	e.p.CheckDeployKeys(ctx, ta)
	e.runAll()
	ks, _ := e.db.DeployKeys(ctx, ta)
	if len(ks) != 2 || ks[0].KeyID != 11 || ks[0].Status != "replace-now" || ks[0].ReadOnly || ks[1].Status != "keep" {
		t.Fatalf("inventory: %+v", ks)
	}
	if _, err := e.p.ReplaceDeployKey(ctx, ta, 70, 11, sshLine(&weak.PublicKey), "alice"); err == nil {
		t.Fatal("a weak replacement was accepted")
	}
	nk, _, _ := ed25519.GenerateKey(rand.Reader)
	id, err := e.p.ReplaceDeployKey(ctx, ta, 70, 11, sshLine(nk), "alice")
	if err != nil {
		t.Fatal(err)
	}
	e.runAll()
	r, pl := e.rotation(ta, id)
	e.gh.Mu.Lock()
	keys := append([]fakegh.DeployKey{}, e.gh.Repos["acme/infra"].DeployKeys...)
	e.gh.Mu.Unlock()
	if r.Stage != 1 || r.State != "waiting" || len(keys) != 3 || keys[2].ReadOnly || pl.Replacement.NewID != keys[2].ID {
		t.Fatalf("after add: %+v %+v %+v", r, pl.Replacement, keys)
	}
	if err := e.p.ConfirmRotation(ctx, ta, id, "alice"); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	r, _ = e.rotation(ta, id)
	e.gh.Mu.Lock()
	keys = e.gh.Repos["acme/infra"].DeployKeys
	e.gh.Mu.Unlock()
	if r.State != "done" || len(keys) != 2 || keys[0].ID != 12 {
		t.Fatalf("after finish: %+v %+v", r, keys)
	}
	ks, _ = e.db.DeployKeys(ctx, ta)
	if len(ks) != 2 || ks[0].Status != "keep" || ks[1].Status != "keep" {
		t.Fatalf("inventory after: %+v", ks)
	}
}

// TestPurgeStage3: thirty days after the App is uninstalled, a tenant's
// canaries, decisions, rotations, client sightings, deploy keys, runners
// and enrolment tokens go with the rest.
func TestPurgeStage3(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	CanaryPoll, CanaryPatience = time.Hour, 2*time.Hour
	t.Cleanup(func() { CanaryPoll, CanaryPatience = 15*time.Second, 4*time.Minute })
	e.gh.PushHuman("acme/infra", "main", "ssh/sshd_config", sshdConfig)
	ta, ch := e.openNginxChange()
	l := logs{t.TempDir()}
	for _, n := range []string{"c.log", "b.log", "auth.log"} {
		l.add(n, "")
	}
	e.db.RunnerEnrolled(ctx, ta, "runner-x", "1", time.Now().Add(time.Hour))
	e.db.NewEnrolmentToken(ctx, ta, time.Hour)
	fr := &fakeRunner{id: "runner-x", tenant: ta, st: RunnerStore{DB: e.db}, r: &runner.Runner{Allow: runner.Allow{Logs: []string{l.dir + "/*"}}}}
	spec := DefaultCanary()
	spec.Window = 0
	spec.Steps = []CanaryStep{{Name: "one", Canary: CanaryArm{Runner: "runner-x", Access: l.path("c.log"), Format: TapFormat},
		Control: &CanaryArm{Runner: "runner-x", Access: l.path("b.log"), Format: TapFormat}}}
	cid, _ := e.p.StartCanary(ctx, ta, ch.ID, spec, "alice")
	e.runAll()
	for i := 0; i < 3; i++ { // the mark and two windows
		l.add("c.log", access(5, "X25519MLKEM768", "curl/8.5.0"))
		l.add("b.log", access(5, "X25519", "curl/8.5.0"))
		fr.drain(t)
		e.advance("canary.window")
		e.runAll()
		e.advance("canary.window")
		e.runAll()
	}
	e.db.AddCanaryDecision(ctx, ta, store.CanaryDecision{ChangeID: ch.ID, CanaryID: cid, Action: "promote", Reason: "test", Totals: []byte("{}")})
	rid, _ := e.p.StartHostKeyRotation(ctx, ta, "acme/infra", HostKeySpec{Config: "ssh/sshd_config", OldKey: "/a", NewKey: "/b", Runner: "runner-x", Log: l.path("auth.log")}, "alice")
	e.db.SeeClients(ctx, ta, rid, time.Now(), []store.ClientSeen{{ID: "u SHA256:x", First: time.Now(), Last: time.Now()}})
	e.db.SetDeployKeys(ctx, ta, 70, []store.DeployKey{{KeyID: 1, Title: "k", KeyType: "ssh-rsa", Bits: 1024, Status: "replace-now", Reason: "r"}})
	count := func() int {
		n := 0
		e.pg.Owner.QueryRow(`SELECT (SELECT count(*) FROM canary) + (SELECT count(*) FROM canary_window) + (SELECT count(*) FROM canary_decision) +
			(SELECT count(*) FROM rotation) + (SELECT count(*) FROM rotation_client) + (SELECT count(*) FROM deploy_key) +
			(SELECT count(*) FROM runner) + (SELECT count(*) FROM enrolment_token) + (SELECT count(*) FROM job WHERE tenant_id = $1)`, ta).Scan(&n)
		return n
	}
	if n := count(); n < 10 {
		t.Fatalf("only %d rows to purge", n)
	}
	e.hook("installation", "del-a", map[string]any{"action": "deleted", "installation": map[string]any{"id": 7, "account": map[string]any{"id": 70, "login": "acme"}}})
	e.advance("tenant.purge")
	e.runAll()
	var tenants int
	e.pg.Owner.QueryRow(`SELECT count(*) FROM tenant WHERE id = $1`, ta).Scan(&tenants)
	if n := count(); n != 0 || tenants != 0 {
		t.Fatalf("after the purge: %d Stage 3 rows, %d tenant rows", n, tenants)
	}
}
