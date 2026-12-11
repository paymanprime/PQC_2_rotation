package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/labruns"
	"github.com/paymanprime/rotation_pqc/internal/runner"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// openNginxChange takes acme through install, the OpenSSL answer and a lab
// run to an open pull request for the api.example.com nginx change.
func (e *env) openNginxChange() (string, store.Change) {
	t, ctx := e.t, context.Background()
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	e.runAll()
	ta, _ := e.db.InstallationTenant(ctx, 7)
	var api store.Finding
	for _, f := range e.findings(ta, "nginx") {
		if strings.Contains(string(f.Location), "api.example.com") {
			api = f
		}
	}
	if _, err := e.p.Answer(ctx, ta, api.ID, "OpenSSL 3.5.1", "alice"); err != nil {
		t.Fatal(err)
	}
	reg, _ := labruns.New([]labruns.Run{sealedRun("run-nginx-35", "kex/nginx@1", "openssl 3.5", true)})
	e.p.Labs = reg
	e.runAll()
	ch, _ := e.db.ChangeForFinding(ctx, ta, api.ID)
	if err := e.p.RequestPR(ctx, ta, ch.ID); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	c, _ := e.db.ChangeByID(ctx, ta, ch.ID)
	if c.Status != "open" || c.PR == 0 {
		t.Fatalf("no open change: %+v", c)
	}
	return ta, c
}

// fakeRunner works through a tenant's runner jobs in process, as a runner
// would over the channel: the store hands out jobs and takes results.
type fakeRunner struct {
	id, tenant string
	r          *runner.Runner
	st         RunnerStore
}

func (f *fakeRunner) drain(t *testing.T) int {
	n := 0
	for {
		j, err := f.st.Next(context.Background(), f.tenant, f.id)
		if err != nil {
			t.Fatal(err)
		}
		if j == nil {
			return n
		}
		res := f.r.Run(context.Background(), *j)
		if ok, err := f.st.Complete(context.Background(), f.tenant, f.id, res); err != nil || !ok {
			t.Fatalf("complete %s: %v %v", j.ID, ok, err)
		}
		n++
	}
}

type logs struct{ dir string }

func (l logs) path(name string) string { return filepath.Join(l.dir, name) }

func (l logs) add(name, lines string) {
	f, _ := os.OpenFile(l.path(name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	f.WriteString(lines)
	f.Close()
}

func access(n int, curve, ua string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "2027-04-01T10:00:00+00:00 10.0.%d.%d 1 TLSv1.3 %s \"%s\" 200\n", i/250, i%250, curve, ua)
	}
	return b.String()
}

func failures(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "2027/04/01 10:00:00 [info] 7#7: *%d SSL_do_handshake() failed (SSL: error:0A000065:SSL routines::no suitable key share) while SSL handshaking, client: 10.1.0.%d, server: 0.0.0.0:443\n", i, i%250)
	}
	return b.String()
}

// stepWindows runs worker and runner in turn until neither has work,
// writing each arm's traffic for a window before the runner reads it.
// The worker asks (runner jobs), the traffic is written, the runner
// answers, and the collect job, which would wait CanaryPoll, is let run.
func (e *env) stepWindows(fr *fakeRunner, traffic func(n int), max int) {
	e.runAll()
	for i := 0; i < max; i++ {
		traffic(i)
		ran := fr.drain(e.t)
		e.advance("canary.window")
		e.runAll()
		// The next window's ask waits a window; the collect after it waits
		// for the runner, which answers at the top of the loop.
		e.db.SQL.Exec(`UPDATE job SET run_after = now() WHERE kind = 'canary.window' AND key LIKE '%/ask' AND done_at IS NULL`)
		e.runAll()
		if ran == 0 {
			return
		}
	}
	e.t.Fatalf("no decision in %d windows", max)
}

// TestCanaryRollsBackAHarmfulChange: the canary host refuses the P-256
// clients (its error log has their failures, without a class), the control
// host serves them; the controller rolls back within a few windows, the
// decision is stored with its counts and posted on the pull request.
func TestCanaryRollsBackAHarmfulChange(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	CanaryPoll, CanaryPatience = time.Hour, 2*time.Hour
	t.Cleanup(func() { CanaryPoll, CanaryPatience = 15*time.Second, 4*time.Minute })
	ta, ch := e.openNginxChange()
	l := logs{t.TempDir()}
	for _, n := range []string{"c-access.log", "c-error.log", "b-access.log", "b-error.log"} {
		l.add(n, "")
	}
	e.db.RunnerEnrolled(ctx, ta, "runner-web", "1", time.Now().Add(time.Hour))
	fr := &fakeRunner{id: "runner-web", tenant: ta, st: RunnerStore{DB: e.db}, r: &runner.Runner{Allow: runner.Allow{Logs: []string{l.dir + "/*"}}}}

	spec := DefaultCanary()
	spec.Window = 0
	spec.Steps = []CanaryStep{
		{Name: "web-1 of pool web",
			Canary:  CanaryArm{Runner: "runner-web", Access: l.path("c-access.log"), Error: l.path("c-error.log"), Format: TapFormat},
			Control: &CanaryArm{Runner: "runner-web", Access: l.path("b-access.log"), Error: l.path("b-error.log"), Format: TapFormat}},
		{Name: "pool web"}, // its arms are given when it is deployed
	}
	bad := spec
	bad.Steps = []CanaryStep{spec.Steps[0]}
	bad.Steps[0].Control = &CanaryArm{Runner: "runner-web", Access: l.path("b-access.log"), Format: "$remote_addr $status"}
	if _, err := e.p.StartCanary(ctx, ta, ch.ID, bad, "alice"); err == nil || !strings.Contains(err.Error(), "$ssl_curve") {
		t.Fatalf("an access log without $ssl_curve: %v", err)
	}
	id, err := e.p.StartCanary(ctx, ta, ch.ID, spec, "alice")
	if err != nil {
		t.Fatal(err)
	}
	l.add("c-access.log", access(500, "X25519", "Go-http-client/1.1")) // before the mark: not counted
	e.stepWindows(fr, func(n int) {
		l.add("c-access.log", access(100, "X25519MLKEM768", "Go-http-client/1.1"))
		l.add("c-error.log", failures(10)) // the P-256 clients, refused
		l.add("b-access.log", access(100, "X25519MLKEM768", "Go-http-client/1.1")+access(10, "P-256", "curl/8.5.0"))
	}, 20)
	c, err := e.db.CanaryByID(ctx, ta, id)
	if err != nil || c.State != "rolled-back" {
		t.Fatalf("canary: %+v %v", c, err)
	}
	ds, _ := e.db.CanaryDecisions(ctx, ta, id)
	if len(ds) != 1 || ds[0].Action != "rollback" || ds[0].Windows > 6 {
		t.Fatalf("decisions: %+v", ds)
	}
	t.Logf("rolled back after %d windows: %s", ds[0].Windows, ds[0].Reason)
	repo := e.gh.Repos["acme/infra"]
	last := repo.Comments[len(repo.Comments)-1]
	if last.Number != ch.PR || !strings.Contains(last.Body, "rollback") || !strings.Contains(last.Body, "| openssl-clients |") {
		t.Fatalf("comment: %+v", last)
	}
	// The windows are stored: replaying them gives the same decision.
	if d, _ := e.p.replay(ctx, ta, id, 0, spec); string(d.Action) != "rollback" {
		t.Fatalf("replay: %+v", d)
	}
	// A person judges the rollback; M6 counts the unnecessary ones.
	if err := e.db.JudgeDecision(ctx, ta, ds[0].ID, "right", "alice"); err != nil {
		t.Fatal(err)
	}
}

// TestCanaryThinTrafficSoaksThenWidens: no failures on either arm, so the
// two-arm test cannot decide; after its window limit it hands over to the
// soak, which promotes; the customer deploys the next step with no control
// arm, which the soak alone watches, and the rollout completes.
func TestCanaryThinTrafficSoaksThenWidens(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	CanaryPoll, CanaryPatience = time.Hour, 2*time.Hour
	t.Cleanup(func() { CanaryPoll, CanaryPatience = 15*time.Second, 4*time.Minute })
	ta, ch := e.openNginxChange()
	l := logs{t.TempDir()}
	for _, n := range []string{"c-access.log", "c-error.log", "b-access.log", "b-error.log", "all-access.log", "all-error.log"} {
		l.add(n, "")
	}
	e.db.RunnerEnrolled(ctx, ta, "runner-web", "1", time.Now().Add(time.Hour))
	fr := &fakeRunner{id: "runner-web", tenant: ta, st: RunnerStore{DB: e.db}, r: &runner.Runner{Allow: runner.Allow{Logs: []string{l.dir + "/*"}}}}
	spec := DefaultCanary()
	spec.Window = 0
	spec.Config.MaxWindows = 4
	spec.Steps = []CanaryStep{
		{Name: "web-1 of pool web",
			Canary:  CanaryArm{Runner: "runner-web", Access: l.path("c-access.log"), Error: l.path("c-error.log"), Format: TapFormat},
			Control: &CanaryArm{Runner: "runner-web", Access: l.path("b-access.log"), Error: l.path("b-error.log"), Format: TapFormat}},
		{Name: "pool web", Canary: CanaryArm{Runner: "runner-web", Access: l.path("all-access.log"), Error: l.path("all-error.log"), Format: TapFormat}},
	}
	id, err := e.p.StartCanary(ctx, ta, ch.ID, spec, "alice")
	if err != nil {
		t.Fatal(err)
	}
	quiet := func(int) {
		l.add("c-access.log", access(20, "X25519MLKEM768", "Mozilla/5.0 Chrome/140"))
		l.add("b-access.log", access(20, "X25519", "Mozilla/5.0 Chrome/140"))
	}
	e.stepWindows(fr, quiet, 20)
	c, _ := e.db.CanaryByID(ctx, ta, id)
	ds, _ := e.db.CanaryDecisions(ctx, ta, id)
	if c.State != "waiting" || len(ds) != 2 {
		t.Fatalf("after step 1: %s %+v", c.State, ds)
	}
	acts := []string{ds[1].Action, ds[0].Action} // newest first
	if acts[0] != "insufficient" || acts[1] != "promote" || !strings.Contains(ds[0].Reason, "soak") {
		t.Fatalf("step 1 decisions: %+v", ds)
	}
	if err := e.p.NextStep(ctx, ta, id, spec.Steps[1]); err != nil {
		t.Fatal(err)
	}
	e.stepWindows(fr, func(int) {
		l.add("all-access.log", access(50, "X25519MLKEM768", "Mozilla/5.0 Chrome/140"))
	}, 20)
	c, _ = e.db.CanaryByID(ctx, ta, id)
	if c.State != "done" {
		t.Fatalf("after step 2: %s %s", c.State, c.Plan)
	}
	if err := e.p.NextStep(ctx, ta, id, spec.Steps[1]); err == nil {
		t.Fatal("a finished canary took another step")
	}
	t.Logf("plan: %s", c.Plan)
}

// TestCanaryRunnerSilent: a runner that does not answer costs windows, not
// the canary; one that stays silent for an hour stops it with a note.
func TestCanaryRunnerSilent(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	CanaryPoll, CanaryPatience = time.Hour, 0
	t.Cleanup(func() { CanaryPoll, CanaryPatience = 15*time.Second, 4*time.Minute })
	ta, ch := e.openNginxChange()
	l := logs{t.TempDir()}
	l.add("c.log", "")
	l.add("b.log", "")
	e.db.RunnerEnrolled(ctx, ta, "runner-web", "1", time.Now().Add(time.Hour))
	fr := &fakeRunner{id: "runner-web", tenant: ta, st: RunnerStore{DB: e.db}, r: &runner.Runner{Allow: runner.Allow{Logs: []string{l.dir + "/*"}}}}
	spec := DefaultCanary()
	spec.Steps = []CanaryStep{{Name: "web-1",
		Canary:  CanaryArm{Runner: "runner-web", Access: l.path("c.log"), Format: TapFormat},
		Control: &CanaryArm{Runner: "runner-web", Access: l.path("b.log"), Format: TapFormat}}}
	id, _ := e.p.StartCanary(ctx, ta, ch.ID, spec, "alice")
	e.runAll()
	e.advance("canary.window") // the mark's collect, with no answer
	e.runAll()
	e.advance("canary.window") // window 1 asks again, and marks: it has no cursors
	e.runAll()
	if n := fr.drain(t); n != 4 { // two stale marks, two new ones
		t.Fatalf("runner jobs: %d", n)
	}
	e.advance("canary.window")
	e.runAll()
	c, _ := e.db.CanaryByID(ctx, ta, id)
	if c.State != "watching" || !strings.Contains(string(c.Cursors), "0/canary/access") {
		t.Fatalf("after the late mark: %s %s", c.State, c.Cursors)
	}
	if ws, _ := e.db.CanaryWindows(ctx, ta, id, 0, false); len(ws) != 0 {
		t.Fatalf("a mark was stored as a window: %d", len(ws))
	}
	for i := 0; i < 2*CanaryGiveUp; i++ {
		e.advance("canary.window")
		e.runAll()
	}
	c, _ = e.db.CanaryByID(ctx, ta, id)
	if c.State != "stopped" || !strings.Contains(c.Note, "not answered") {
		t.Fatalf("silent runner: %s %q %s %v", c.State, c.Note, c.Plan, e.due("canary.window"))
	}
}

func albLines(n, port int, status, group string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "2027-04-01T10:00:%02d.000000Z 198.51.100.%d 5%04d %d TLSv1.3 TLS_AES_128_GCM_SHA256 0.004 - - - %s TID_%d %s app/web/50dc6c495c0c9188 10.20.0.17\n",
			i%60, i%250, i, port, status, i, group)
	}
	return b.String()
}

// TestCanaryOnConnectionLogs: a load-balancer change, canary on a second
// listener (8443) and control on the first (443), read from the
// customer's connection logs through their role, not by a runner. The
// canary listener refuses some clients; the pooled test rolls back.
func TestCanaryOnConnectionLogs(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	CanaryPoll, CanaryPatience = time.Hour, 2*time.Hour
	t.Cleanup(func() { CanaryPoll, CanaryPatience = 15*time.Second, 4*time.Minute })
	ta, ch := e.openNginxChange() // any open change: the arms are what differ
	conn, _ := e.db.AddAWSConnection(ctx, ta, "arn:aws:iam::111122223333:role/autopilot-read", "eu-west-1")
	e.aws.Trust(conn.RoleARN, conn.ExternalID)
	prefix := "conn/AWSLogs/111122223333/elasticloadbalancing/eu-west-1/"
	e.aws.PutObject("acme-alb-logs", prefix+"2027/04/01/a-0900.log", []byte(albLines(50, 443, "Success", "X25519"))) // before the mark
	spec := DefaultCanary()
	spec.Window = 0
	alb := func(port int) *ALBLogs {
		return &ALBLogs{Connection: conn.ID, Region: "eu-west-1", Bucket: "acme-alb-logs", Prefix: prefix, Port: port}
	}
	spec.Steps = []CanaryStep{{Name: "listener 8443", Canary: CanaryArm{ALB: alb(8443)}, Control: &CanaryArm{ALB: alb(443)}}}
	id, err := e.p.StartCanary(ctx, ta, ch.ID, spec, "alice")
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 6; i++ {
		e.advance("canary.window")
		e.runAll()
		e.aws.PutObject("acme-alb-logs", fmt.Sprintf("%s2027/04/01/b-%04d.log", prefix, i), []byte(albLines(100, 8443, "Success", "X25519MLKEM768")+
			albLines(10, 8443, "Failed:HandshakeFailure", "-")+albLines(110, 443, "Success", "X25519")))
		if c, _ := e.db.CanaryByID(ctx, ta, id); c.State != "marking" && c.State != "watching" {
			break
		}
	}
	c, _ := e.db.CanaryByID(ctx, ta, id)
	ds, _ := e.db.CanaryDecisions(ctx, ta, id)
	if c.State != "rolled-back" || len(ds) != 1 || !strings.Contains(string(ds[0].Totals), `"alb"`) {
		t.Fatalf("canary on connection logs: %s %q %+v", c.State, c.Note, ds)
	}
	t.Logf("%s after %d windows: %s", ds[0].Action, ds[0].Windows, ds[0].Reason)
	// No runner job was made.
	var n int
	e.db.SQL.QueryRow(`SELECT count(*) FROM job WHERE kind = 'runner.job'`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d runner jobs", n)
	}
	// A bucket the role cannot list stops a canary with a note.
	spec.Steps[0].Canary.ALB.Bucket, spec.Steps[0].Control.ALB.Bucket = "missing", "missing"
	id2, _ := e.p.StartCanary(ctx, ta, ch.ID, spec, "alice")
	for i := 0; i < 3; i++ {
		e.advance("canary.window")
		e.runAll()
	}
	if c, _ := e.db.CanaryByID(ctx, ta, id2); c.State != "stopped" || !strings.Contains(c.Note, "s3://missing/") {
		t.Fatalf("a canary without access: %s %q", c.State, c.Note)
	}
}
