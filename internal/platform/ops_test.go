package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/evidence"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// signIn runs the OAuth redirect as user and returns a browser with the
// session cookie.
func (e *env) signIn(user int64) (*http.Client, *http.Response) {
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if strings.Contains(req.URL.Path, "/login/oauth/authorize") {
			return fmt.Errorf("redirect:%s/callback?code=%s&state=%s", e.srv.URL, e.gh.NewCode(user), url.QueryEscape(req.URL.Query().Get("state")))
		}
		return nil
	}}
	_, err := browser.Get(e.srv.URL + "/login")
	resp, err := browser.Get(strings.TrimPrefix(err.(*url.Error).Err.Error(), "redirect:"))
	if err != nil {
		e.t.Fatal(err)
	}
	return browser, resp
}

func get(t *testing.T, c *http.Client, u string) (int, string) {
	r, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	return r.StatusCode, string(b)
}

func post(t *testing.T, c *http.Client, u string, v url.Values) (int, string, string) {
	r, err := c.PostForm(u, v)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	return r.StatusCode, r.Request.URL.String(), string(b)
}

var reCSRF = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// runAll drains every kind; jobs scheduled later are not ready.
func (e *env) runAll() {
	for i := 0; i < 100; i++ {
		ran, err := e.p.RunOnce(context.Background(), Kinds)
		if err != nil {
			e.t.Fatal(err)
		}
		if !ran {
			return
		}
	}
	e.t.Fatal("queue did not drain")
}

// advance makes the jobs of a kind ready now, as if their time had come,
// and reports when they were due, in hours from now.
func (e *env) advance(kind string) []float64 {
	rows, err := e.db.SQL.Query(`UPDATE job SET run_after = now() WHERE kind = $1 AND done_at IS NULL AND run_after > now()
		RETURNING extract(epoch FROM (run_after - now()))`, kind)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []float64
	for rows.Next() {
		var x float64
		rows.Scan(&x)
		out = append(out, x)
	}
	return out
}

func (e *env) due(kind string) []float64 {
	rows, _ := e.db.SQL.Query(`SELECT extract(epoch FROM (run_after - now())) / 3600 FROM job WHERE kind = $1 AND done_at IS NULL ORDER BY id`, kind)
	defer rows.Close()
	var out []float64
	for rows.Next() {
		var x float64
		rows.Scan(&x)
		out = append(out, x)
	}
	return out
}

type fakeProber struct {
	mu      sync.Mutex
	answers []check.Report
	hosts   []string
}

func (f *fakeProber) Check(_ context.Context, host string) check.Report {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts = append(f.hosts, host)
	r := f.answers[0]
	if len(f.answers) > 1 {
		f.answers = f.answers[1:]
	}
	r.Host, r.CheckedAt = host, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	return r
}

func sealedRun(id, template, server string, pass bool) labruns.Run {
	r := labruns.Run{Schema: labruns.Schema, ID: id, Template: template, Server: server, Where: "sandbox", Tool: "test",
		Started: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), Finished: time.Date(2026, 12, 10, 0, 1, 0, 0, time.UTC),
		Peers: []labruns.Peer{{Name: "go-default", Version: "go1.27"}}}
	for _, n := range labruns.Required {
		r.Properties = append(r.Properties, labruns.Property{Name: n, Pass: pass || n != "V3", Detail: n + " held for 1 peer"})
	}
	r.Seal()
	return r
}

func (e *env) findings(tenant, client string) []store.Finding {
	q, _ := e.db.Queue(context.Background(), tenant)
	var out []store.Finding
	for _, f := range q {
		if f.Client == client {
			out = append(out, f)
		}
	}
	return out
}

func (e *env) push(installation, repoID int64, full string) {
	sha := e.gh.Repos[full].Ref("main")
	e.hook("push", "push-"+sha, map[string]any{"ref": "refs/heads/main", "after": sha, "installation": map[string]any{"id": installation},
		"repository": map[string]any{"id": repoID, "full_name": full, "default_branch": "main"}})
}

// TestOperations covers what happens after the first pull request: an
// answer unblocks an assisted finding; a key-exchange change waits for a
// lab run; rescans keep open and merged changes; a closed pull request is
// offered again; a merge opens an evidence record that probes close; and
// the installation's lifecycle (repositories removed, suspension,
// uninstall and purge) and the daily AWS chain.
func TestOperations(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	e.runAll()
	ta, _ := e.db.InstallationTenant(ctx, 7)

	// nginx findings wait for the OpenSSL version.
	nginx := e.findings(ta, "nginx")
	if len(nginx) == 0 {
		t.Fatal("no nginx findings")
	}
	var api store.Finding
	for _, f := range nginx {
		if f.Status != "assisted" {
			t.Fatalf("nginx finding without an OpenSSL version: %s", f.Status)
		}
		if strings.Contains(string(f.Location), "api.example.com") {
			api = f
		}
	}
	browser, resp := e.signIn(501)
	resp.Body.Close()
	code, page := get(t, browser, e.srv.URL+"/t/"+ta+"/f/"+api.ID)
	if code != 200 || !strings.Contains(page, "Which OpenSSL does nginx run with") || !strings.Contains(page, "nginx -V") {
		t.Fatalf("finding page has no question:\n%s", page)
	}
	csrf := reCSRF.FindStringSubmatch(page)[1]
	if code, _, body := post(t, browser, e.srv.URL+"/t/"+ta+"/f/"+api.ID+"/answer", url.Values{"csrf": {csrf}, "value": {"yes"}}); code != 400 ||
		!strings.Contains(body, "does not name a version") {
		t.Fatalf("a non-answer was accepted: %d %s", code, body)
	}
	code, at, page := post(t, browser, e.srv.URL+"/t/"+ta+"/f/"+api.ID+"/answer", url.Values{"csrf": {csrf}, "value": {"OpenSSL 3.5.1 1 Jul 2025"}})
	if code != 200 || !strings.Contains(at, "answered=3.5.1") || !strings.Contains(page, "Answer saved: 3.5.1") {
		t.Fatalf("answer: %d %s", code, at)
	}
	e.runAll()

	// The scan now plans changes; with no lab run they are unverified and
	// cannot be opened.
	api, _ = e.db.FindingByID(ctx, ta, api.ID)
	ch, _ := e.db.ChangeForFinding(ctx, ta, api.ID)
	if api.Status != "change" || ch == nil || ch.Status != "unverified" || ch.Server != "openssl 3.5" || ch.LabRun != "" {
		t.Fatalf("after the answer: %s %+v", api.Status, ch)
	}
	if err := e.p.RequestPR(ctx, ta, ch.ID); err == nil {
		t.Fatal("an unverified change was accepted for a pull request")
	}
	if _, page := get(t, browser, e.srv.URL+"/t/"+ta+"/f/"+api.ID); !strings.Contains(page, "No lab run stands behind") || strings.Contains(page, "Open a pull request") {
		t.Fatalf("unverified change page:\n%s", page)
	}

	// A failing run does not verify; a passing one does, and is cited.
	bad := sealedRun("run-nginx-fail", "kex/nginx@1", "openssl 3.5", false)
	good := sealedRun("run-nginx-35", "kex/nginx@1", "openssl 3.5", true)
	good.Finished = bad.Finished.Add(time.Hour)
	good.Seal()
	reg, err := labruns.New([]labruns.Run{bad})
	if err != nil {
		t.Fatal(err)
	}
	e.p.Labs = reg
	e.db.Enqueue(ctx, ta, "scan.repo", "70/lab-1", scanPayload{Installation: 7, RepoID: 70, Owner: "acme", Repo: "infra", Ref: "HEAD"})
	e.runAll()
	if c, _ := e.db.ChangeByID(ctx, ta, ch.ID); c.Status != "unverified" || c.LabRun != "run-nginx-fail" {
		t.Fatalf("with a failing run: %+v", c)
	}
	reg, _ = labruns.New([]labruns.Run{bad, good})
	e.p.Labs = reg
	e.db.Enqueue(ctx, ta, "scan.repo", "70/lab-2", scanPayload{Installation: 7, RepoID: 70, Owner: "acme", Repo: "infra", Ref: "HEAD"})
	e.runAll()
	c, _ := e.db.ChangeByID(ctx, ta, ch.ID)
	var results []struct {
		Property string
		Pass     bool
	}
	json.Unmarshal(c.Results, &results)
	cites := 0
	for _, r := range results {
		if strings.Contains(r.Property, "(lab run run-nginx-35)") && r.Pass {
			cites++
		}
	}
	if c.Status != "verified" || c.LabRun != "run-nginx-35" || cites != 5 { // V2 to V6
		t.Fatalf("with a passing run: %s %s %+v", c.Status, c.LabRun, results)
	}
	if err := e.p.RequestPR(ctx, ta, c.ID); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	repo := e.gh.Repos["acme/infra"]
	c, _ = e.db.ChangeByID(ctx, ta, ch.ID)
	last := repo.PRs[len(repo.PRs)-1]
	if c.Status != "open" || c.PR == 0 || !strings.Contains(last.Body, "lab run `run-nginx-35`") ||
		!strings.Contains(repo.Checks[len(repo.Checks)-1].Title, "lab run run-nginx-35") {
		t.Fatalf("pull request for the nginx change: %+v\n%s", c, last.Body)
	}
	if _, page := get(t, browser, e.srv.URL+"/t/"+ta+"/f/"+api.ID); !strings.Contains(page, "run-nginx-35") || !strings.Contains(page, "/acme/infra/pull/") {
		t.Fatalf("finding page after the pull request:\n%s", page)
	}

	// A push that does not touch the file keeps the pull request open.
	e.gh.PushHuman("acme/infra", "main", "README.md", "unrelated\n")
	e.push(7, 70, "acme/infra")
	e.runAll()
	if c, _ := e.db.ChangeByID(ctx, ta, ch.ID); c.Status != "open" || c.PR == 0 {
		t.Fatalf("after an unrelated push: %+v", c)
	}

	// Closed without merging: the change is closed, and the next scan
	// offers it again with its pull request remembered.
	e.hook("pull_request", "pr-closed", map[string]any{"action": "closed", "installation": map[string]any{"id": 7},
		"pull_request": map[string]any{"number": c.PR, "merged": false, "head": map[string]any{"ref": c.Branch}}})
	if c, _ := e.db.ChangeByID(ctx, ta, ch.ID); c.Status != "closed" {
		t.Fatalf("after close: %s", c.Status)
	}
	e.gh.PushHuman("acme/infra", "main", "README.md", "unrelated again\n")
	e.push(7, 70, "acme/infra")
	e.runAll()
	if c, _ := e.db.ChangeByID(ctx, ta, ch.ID); c.Status != "verified" || c.CommitSHA == "" {
		t.Fatalf("after a rescan of a closed change: %+v", c)
	}
	e.p.RequestPR(ctx, ta, ch.ID)
	e.runAll()
	c, _ = e.db.ChangeByID(ctx, ta, ch.ID)

	// Merged: the evidence record opens and a probe is due in an hour. The
	// first look still sees a classical group; the second, a day later, the
	// hybrid, and the record closes.
	prober := &fakeProber{answers: []check.Report{{Verdict: "pass", PQ: "no"}, {Verdict: "pass", PQ: "yes"}}}
	e.p.Prober = prober
	e.hook("pull_request", "pr-merged", map[string]any{"action": "closed", "installation": map[string]any{"id": 7},
		"pull_request": map[string]any{"number": c.PR, "merged": true, "merge_commit_sha": "m1", "head": map[string]any{"ref": c.Branch}}})
	e.runAll()
	ev, err := e.db.EvidenceFor(ctx, ta, ch.ID)
	if err != nil || ev.ProbeHost != "api.example.com" || ev.ClosedAt != nil {
		t.Fatalf("evidence after merge: %+v %v", ev, err)
	}
	if d := e.due("probe.endpoint"); len(d) != 1 || d[0] < 0.9 || d[0] > 1.1 {
		t.Fatalf("first probe due in %v hours", d)
	}
	// A rescan after the merge does not reopen the change.
	e.gh.PushHuman("acme/infra", "main", "README.md", "after the merge\n")
	e.push(7, 70, "acme/infra")
	e.runAll()
	if c, _ := e.db.ChangeByID(ctx, ta, ch.ID); c.Status != "merged" {
		t.Fatalf("a rescan changed a merged change: %s", c.Status)
	}
	e.advance("probe.endpoint")
	e.runAll()
	ev, _ = e.db.EvidenceFor(ctx, ta, ch.ID)
	if ev.Probes != 1 || ev.ClosedAt != nil {
		t.Fatalf("after the first probe: %+v", ev)
	}
	if d := e.due("probe.endpoint"); len(d) != 1 || d[0] < 23.9 || d[0] > 24.1 {
		t.Fatalf("second probe due in %v hours", d)
	}
	e.advance("probe.endpoint")
	e.runAll()
	ev, _ = e.db.EvidenceFor(ctx, ta, ch.ID)
	var rec evidence.Record
	json.Unmarshal(ev.Record, &rec)
	if ev.Outcome != "pass" || ev.ClosedAt == nil || !rec.Valid() || rec.Digest != ev.Digest || rec.LabRun != "run-nginx-35" ||
		len(rec.Probes) != 2 || !rec.Probes[1].Closes || rec.MergeCommit != "m1" || len(e.due("probe.endpoint")) != 0 {
		t.Fatalf("closed evidence: %+v\n%s", ev, ev.Record)
	}
	if strings.Join(prober.hosts, ",") != "api.example.com,api.example.com" {
		t.Fatalf("probed %v", prober.hosts)
	}
	code, body := get(t, browser, e.srv.URL+"/t/"+ta+"/c/"+ch.ID+"/evidence.json")
	if code != 200 || !strings.Contains(body, `"schema": "autopilot.evidence.app/1"`) || !strings.Contains(body, `"outcome": "pass"`) {
		t.Fatalf("evidence download: %d\n%s", code, body)
	}

	// A repository added later: its sshd finding needs the OpenSSH version.
	// With the answer and a lab run it is verified; merged, its record
	// closes at once, since the prober speaks TLS only.
	ops := e.gh.AddRepo(7, "acme", "ops", files(t, "../kex/testdata/repo/ssh", "ssh/"))
	_ = ops
	e.hook("installation_repositories", "d-add", map[string]any{"action": "added", "installation": map[string]any{"id": 7},
		"repositories_added": []map[string]any{{"id": 71, "name": "ops", "full_name": "acme/ops"}}})
	e.runAll()
	sshd := e.findings(ta, "sshd")
	if len(sshd) != 1 || sshd[0].Status != "assisted" {
		t.Fatalf("sshd findings: %+v", sshd)
	}
	if _, err := e.p.Answer(ctx, ta, sshd[0].ID, "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024", "alice"); err != nil {
		t.Fatal(err)
	}
	reg, _ = labruns.New([]labruns.Run{bad, good, sealedRun("run-sshd-96", "kex/sshd@1", "openssh 9.6", true)})
	e.p.Labs = reg
	e.runAll()
	sc, _ := e.db.ChangeForFinding(ctx, ta, sshd[0].ID)
	if sc == nil || sc.Status != "verified" || sc.LabRun != "run-sshd-96" {
		t.Fatalf("sshd change: %+v", sc)
	}
	e.p.RequestPR(ctx, ta, sc.ID)
	e.runAll()
	*sc, _ = e.db.ChangeByID(ctx, ta, sc.ID)
	e.hook("pull_request", "pr-ssh", map[string]any{"action": "closed", "installation": map[string]any{"id": 7},
		"pull_request": map[string]any{"number": sc.PR, "merged": true, "head": map[string]any{"ref": sc.Branch}}})
	e.runAll()
	if ev, err := e.db.EvidenceFor(ctx, ta, sc.ID); err != nil || ev.Outcome != "not-probeable" || ev.ClosedAt == nil {
		t.Fatalf("ssh evidence: %+v %v", ev, err)
	}

	// The repository is taken out of the installation: its findings leave
	// the queue and scans of it do nothing.
	e.hook("installation_repositories", "d-rm", map[string]any{"action": "removed", "installation": map[string]any{"id": 7},
		"repositories_removed": []map[string]any{{"id": 71, "name": "ops", "full_name": "acme/ops"}}})
	if len(e.findings(ta, "sshd")) != 0 {
		t.Fatal("findings of a removed repository are still on the queue")
	}
	before := len(e.gh.Requests)
	e.db.Enqueue(ctx, ta, "scan.repo", "71/after-removal", scanPayload{Installation: 7, RepoID: 71, Owner: "acme", Repo: "ops", Ref: "HEAD"})
	e.runAll()
	if len(e.gh.Requests) != before {
		t.Fatalf("a removed repository was fetched: %v", e.gh.Requests[before:])
	}

	// Suspended: sign-in finds nothing to open and jobs do not call GitHub.
	// Unsuspended: every repository is scanned again.
	e.hook("installation", "d-susp", map[string]any{"action": "suspend", "installation": map[string]any{"id": 7, "account": map[string]any{"id": 70, "login": "acme"}}})
	if _, resp := e.signIn(501); resp.StatusCode != 403 {
		t.Fatalf("sign-in while suspended: %d", resp.StatusCode)
	}
	before = len(e.gh.Requests)
	e.db.Enqueue(ctx, ta, "scan.repo", "70/while-suspended", scanPayload{Installation: 7, RepoID: 70, Owner: "acme", Repo: "infra", Ref: "HEAD"})
	e.runAll()
	if len(e.gh.Requests) != before {
		t.Fatalf("GitHub called for a suspended installation: %v", e.gh.Requests[before:])
	}
	e.hook("installation", "d-unsusp", map[string]any{"action": "unsuspend", "installation": map[string]any{"id": 7, "account": map[string]any{"id": 70, "login": "acme"}}})
	var queued int
	e.db.SQL.QueryRow(`SELECT count(*) FROM job WHERE kind = 'scan.repo' AND key = '70/d-unsusp' AND done_at IS NULL`).Scan(&queued)
	if queued != 1 {
		t.Fatalf("%d rescans after unsuspend", queued)
	}
	e.runAll()
	if _, resp := e.signIn(501); resp.StatusCode != 200 {
		t.Fatalf("sign-in after unsuspend: %d", resp.StatusCode)
	}

	// AWS: each scan queues the next day's first; removing the connection
	// ends the chain and resolves its findings.
	role := "arn:aws:iam::111122223333:role/rotation-autopilot-read"
	conn, _ := e.db.AddAWSConnection(ctx, ta, role, "eu-west-1")
	e.aws.Trust(role, conn.ExternalID)
	if err := e.p.ScanNow(ctx, ta, conn.ID); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	if d := e.due("scan.cloud"); len(d) != 1 || d[0] < 23.9 || d[0] > 24.1 {
		t.Fatalf("next cloud scan due in %v hours", d)
	}
	cloud := 0
	q, _ := e.db.Queue(ctx, ta)
	for _, f := range q {
		if f.Source == "aws" {
			cloud++
		}
	}
	if cloud == 0 {
		t.Fatal("no cloud findings")
	}
	e.db.RemoveAWSConnection(ctx, ta, conn.ID, time.Now())
	e.advance("scan.cloud")
	e.runAll()
	q, _ = e.db.Queue(ctx, ta)
	for _, f := range q {
		if f.Source == "aws" {
			t.Fatalf("finding of a removed connection: %+v", f)
		}
	}
	if d := e.due("scan.cloud"); len(d) != 0 {
		t.Fatalf("the chain went on after removal: %v", d)
	}

	// Uninstalled: the data stays for 30 days, then goes, unless the App is
	// installed again meanwhile.
	e.hook("installation", "d-2", installation(8, "globex", 80, "web"))
	e.runAll()
	tb, _ := e.db.InstallationTenant(ctx, 8)
	for _, d := range []struct{ id, inst string }{{"del-a", "7"}, {"del-b", "8"}} {
		var id int64
		fmt.Sscan(d.inst, &id)
		e.hook("installation", d.id, map[string]any{"action": "deleted", "installation": map[string]any{"id": id, "account": map[string]any{"id": id * 10, "login": "x"}}})
	}
	if _, err := e.db.InstallationTenant(ctx, 7); err != store.ErrNotFound {
		t.Fatalf("a deleted installation still resolves: %v", err)
	}
	if d := e.due("tenant.purge"); len(d) != 2 || d[0] < 30*24-0.1 || d[0] > 30*24+0.1 {
		t.Fatalf("purge due in %v hours", d)
	}
	e.hook("installation", "d-again", installation(8, "globex", 80, "web")) // globex comes back
	e.advance("tenant.purge")
	e.runAll()
	var tenants, jobsLeft int
	e.pg.Owner.QueryRow(`SELECT count(*) FROM tenant WHERE id = $1`, ta).Scan(&tenants)
	e.db.SQL.QueryRow(`SELECT count(*) FROM job WHERE tenant_id = $1`, ta).Scan(&jobsLeft)
	left := 0
	e.db.InTenant(ctx, ta, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT (SELECT count(*) FROM finding) + (SELECT count(*) FROM change) + (SELECT count(*) FROM evidence) +
			(SELECT count(*) FROM repository) + (SELECT count(*) FROM repo_fact) + (SELECT count(*) FROM aws_connection)`).Scan(&left)
	})
	if tenants != 0 || jobsLeft != 0 || left != 0 {
		t.Fatalf("after the purge: %d tenant rows, %d jobs, %d data rows", tenants, jobsLeft, left)
	}
	if q, _ := e.db.Queue(ctx, tb); len(q) == 0 {
		t.Fatal("globex, installed again, lost its data")
	}
}
