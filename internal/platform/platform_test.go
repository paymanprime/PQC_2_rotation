package platform

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/fakeaws"
	"github.com/paymanprime/rotation_pqc/internal/fakegh"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/pgtest"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

func files(t *testing.T, root, prefix string) map[string]string {
	out := map[string]string{}
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		b, _ := os.ReadFile(p)
		name := prefix + filepath.ToSlash(rel)
		if strings.HasSuffix(name, ".sh") {
			name += "*"
		}
		out[name] = string(b)
		return nil
	})
	return out
}

type env struct {
	t      *testing.T
	gh     *fakegh.Server
	db     *store.DB
	p      *Platform
	srv    *httptest.Server
	secret []byte
	n      int
	aws    *fakeaws.Server
	pg     pgtest.Roles
}

func (e *env) hook(event, delivery string, body any) int {
	b, _ := json.Marshal(body)
	m := hmac.New(sha256.New, e.secret)
	m.Write(b)
	req, _ := http.NewRequest("POST", e.srv.URL+"/github/webhook", strings.NewReader(string(b)))
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-GitHub-Delivery", delivery)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (e *env) drain() {
	for i := 0; i < 50; i++ {
		ran, err := e.p.RunOnce(context.Background(), []string{"scan.repo", "pr.open"})
		if err != nil {
			e.t.Fatal(err)
		}
		if !ran {
			return
		}
	}
}

func setup(t *testing.T) *env {
	pg := pgtest.Start(t)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	gh := fakegh.New("12345", &key.PublicKey)
	t.Cleanup(gh.Close)
	perms := map[string]string{"contents": "write", "pull_requests": "write", "checks": "write", "metadata": "read"}
	gh.Insts[7] = &fakegh.Installation{ID: 7, Account: "acme", Repos: map[string]bool{}, Perms: perms}
	gh.Insts[8] = &fakegh.Installation{ID: 8, Account: "globex", Repos: map[string]bool{}, Perms: perms}
	fs := files(t, "../collect/testdata/repo", "")
	for k, v := range files(t, "../kex/testdata/repo/nginx", "nginx/") {
		fs[k] = v
	}
	gh.AddRepo(7, "acme", "infra", fs)
	gh.AddRepo(8, "globex", "web", files(t, "../kex/testdata/repo/infra", "infra/"))
	gh.Users[501], gh.UserInsts[501] = "alice", []int64{7}
	db := &store.DB{SQL: pg.App}
	broker := &ghapp.Broker{AppID: "12345", Signer: ghapp.LocalSigner{Key: key}, Base: gh.TS.URL, HTTP: gh.TS.Client()}
	p := &Platform{DB: db, Broker: broker, Sandbox: InProcess{}, Blobs: &MemBlobs{}, Archive: 64 << 20, Margin: 7 * 24 * time.Hour,
		Now: func() time.Time { return time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC) }}
	fa := fakeaws.New()
	t.Cleanup(fa.Close)
	p.AWS = &awsconn.Client{Creds: awsconn.Credentials{AccessKeyID: "AKIDWORKER", SecretAccessKey: "x"}, HTTP: fa.Client(),
		Endpoint: func(string, string) string { return fa.URL }}
	p.Scanner = "arn:aws:iam::999988887777:role/autopilot-cloud-scanner"
	e := &env{t: t, gh: gh, db: db, p: p, secret: []byte("hook-secret"), aws: fa, pg: pg}
	board := &Board{P: p, Key: []byte("session-key-0123456789"), Lifetime: 8 * time.Hour,
		OAuth: ghapp.OAuth{ClientID: "Iv1.test", ClientSecret: "shh", WebBase: gh.TS.URL, APIBase: gh.TS.URL, HTTP: gh.TS.Client()}}
	e.srv = httptest.NewServer(board.Routes([][]byte{e.secret}))
	board.BaseURL = e.srv.URL
	t.Cleanup(e.srv.Close)
	return e
}

func installation(id int64, login string, repoID int64, repo string) map[string]any {
	return map[string]any{"action": "created", "installation": map[string]any{"id": id, "account": map[string]any{"id": id * 10, "login": login}},
		"repositories": []map[string]any{{"id": repoID, "name": repo, "full_name": login + "/" + repo}}}
}

// TestAppBeta walks the M4 path: install, scan, sign in, see the queue,
// ask for a pull request, get it, merge it.
func TestAppBeta(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if c := e.hook("installation", "d-1", installation(7, "acme", 70, "infra")); c != 202 {
		t.Fatalf("webhook: %d", c)
	}
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra")) // redelivery
	e.hook("installation", "d-2", installation(8, "globex", 80, "web"))
	e.drain()
	ta, _ := e.db.InstallationTenant(ctx, 7)
	tb, _ := e.db.InstallationTenant(ctx, 8)
	qa, _ := e.db.Queue(ctx, ta)
	qb, _ := e.db.Queue(ctx, tb)
	if len(qa) < 15 || len(qb) != 2 {
		t.Fatalf("queues after the first scans: %d and %d", len(qa), len(qb))
	}

	// Sign in as alice through GitHub (the fake), following redirects with a cookie jar.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if strings.Contains(req.URL.Path, "/login/oauth/authorize") {
			state := req.URL.Query().Get("state")
			code := e.gh.NewCode(501)
			return fmt.Errorf("redirect:%s/callback?code=%s&state=%s", e.srv.URL, code, url.QueryEscape(state))
		}
		return nil
	}}
	_, err := browser.Get(e.srv.URL + "/login")
	cb := strings.TrimPrefix(err.(*url.Error).Err.Error(), "redirect:")
	resp, err := browser.Get(cb)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Request.URL.Path != "/t/"+ta+"/" || !strings.Contains(string(page), "renewal-will-fail") {
		t.Fatalf("queue page: %s\n%s", resp.Request.URL, page)
	}
	// Another tenant's queue and findings are not found.
	if r, _ := browser.Get(e.srv.URL + "/t/" + tb + "/"); r.StatusCode != 404 {
		t.Fatalf("tenant B's queue: %d", r.StatusCode)
	}
	if r, _ := browser.Get(e.srv.URL + "/t/" + ta + "/f/" + qb[0].ID); r.StatusCode != 404 {
		t.Fatalf("B's finding through A's path: %d", r.StatusCode)
	}

	// The certbot finding has a verified change; open its page and ask for a pull request.
	var certbot store.Finding
	for _, f := range qa {
		if f.Client == "certbot" && f.Status == "renewal-will-fail" {
			certbot = f
		}
	}
	r, _ := browser.Get(e.srv.URL + "/t/" + ta + "/f/" + certbot.ID)
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	m := regexp.MustCompile(`action="../c/([^/]+)/pr"><input type="hidden" name="csrf" value="([^"]+)"`).FindStringSubmatch(string(body))
	if m == nil {
		t.Fatalf("no pull-request form:\n%s", body)
	}
	change, csrf := m[1], m[2]
	if r, _ := browser.PostForm(e.srv.URL+"/t/"+ta+"/c/"+change+"/pr", url.Values{"csrf": {"wrong"}}); r.StatusCode != 403 {
		t.Fatalf("missing CSRF accepted: %d", r.StatusCode)
	}
	if r, _ := browser.PostForm(e.srv.URL+"/t/"+tb+"/c/"+change+"/pr", url.Values{"csrf": {csrf}}); r.StatusCode != 404 {
		t.Fatalf("request in tenant B: %d", r.StatusCode)
	}
	if r, _ := browser.PostForm(e.srv.URL+"/t/"+ta+"/c/"+change+"/pr", url.Values{"csrf": {csrf}}); r.Request.URL.Path != "/t/"+ta+"/" {
		t.Fatalf("request: %s", r.Request.URL)
	}
	e.drain()
	c, _ := e.db.ChangeByID(ctx, ta, change)
	repo := e.gh.Repos["acme/infra"]
	if c.Status != "open" || c.PR != 1 || len(repo.PRs) != 1 || len(repo.Checks) != 1 || repo.Checks[0].Conclusion != "success" {
		t.Fatalf("pull request: %+v", c)
	}
	conf := repo.Flatten(repo.Ref(c.Branch))["letsencrypt/renewal/api.example.com.conf"]
	if !strings.Contains(conf, "key_type = rsa") || !strings.Contains(repo.PRs[0].Body, "certbot renew --cert-name api.example.com") {
		t.Fatalf("branch or body wrong:\n%s\n%s", conf, repo.PRs[0].Body)
	}
	t.Logf("pull request title: %s", repo.PRs[0].Title)
	t.Logf("pull request body:\n%s", repo.PRs[0].Body)
	t.Logf("check run: %s / %s", repo.Checks[0].Conclusion, repo.Checks[0].Title)

	// GitHub reports the merge; the change is marked and evidence closing is queued.
	e.hook("pull_request", "d-3", map[string]any{"action": "closed", "installation": map[string]any{"id": 7},
		"pull_request": map[string]any{"number": 1, "merged": true, "merge_commit_sha": "abc", "head": map[string]any{"ref": c.Branch}}})
	c, _ = e.db.ChangeByID(ctx, ta, change)
	var jobs int
	e.db.SQL.QueryRow(`SELECT count(*) FROM job WHERE kind = 'evidence.close'`).Scan(&jobs)
	if c.Status != "merged" || jobs != 1 {
		t.Fatalf("after merge: %s, %d evidence jobs", c.Status, jobs)
	}
	var scans int
	e.db.SQL.QueryRow(`SELECT count(*) FROM job WHERE kind = 'scan.repo'`).Scan(&scans)
	if scans != 2 {
		t.Fatalf("%d scan jobs (redelivery must not add one)", scans)
	}

	// Connect AWS. The board shows the trust policy with the tenant's
	// external identifier; the first scan fails until the customer creates
	// the role, then succeeds and puts ACM and listener findings on the queue.
	role := "arn:aws:iam::111122223333:role/rotation-autopilot-read"
	if r, _ := browser.PostForm(e.srv.URL+"/t/"+ta+"/aws", url.Values{"csrf": {csrf}, "role_arn": {"arn:aws:iam::1:user/x"}}); r.StatusCode != 400 {
		t.Fatalf("bad ARN: %d", r.StatusCode)
	}
	r, _ = browser.PostForm(e.srv.URL+"/t/"+ta+"/aws", url.Values{"csrf": {csrf}, "role_arn": {role}, "regions": {"eu-west-1, us-east-1"}})
	body, _ = io.ReadAll(r.Body)
	ext := regexp.MustCompile(`&#34;sts:ExternalId&#34;: &#34;(ap-[0-9a-f]{32})&#34;`).FindStringSubmatch(string(body))
	if r.StatusCode != 200 || ext == nil || !strings.Contains(string(body), "arn:aws:iam::999988887777:role/autopilot-cloud-scanner") {
		t.Fatalf("connect page: %d\n%s", r.StatusCode, body)
	}
	if ran, _ := e.p.RunOnce(ctx, []string{"scan.cloud"}); !ran {
		t.Fatal("no cloud scan job")
	}
	var attempts int
	e.db.SQL.QueryRow(`SELECT attempts FROM job WHERE kind = 'scan.cloud' AND key LIKE '%/initial'`).Scan(&attempts)
	if attempts != 1 {
		t.Fatalf("scan before the role exists: attempts %d", attempts)
	}
	e.aws.Trust(role, ext[1])
	e.db.SQL.Exec(`UPDATE job SET run_after = now() WHERE kind = 'scan.cloud' AND key LIKE '%/initial'`)
	if ran, err := e.p.RunOnce(ctx, []string{"scan.cloud"}); !ran || err != nil {
		t.Fatal("cloud scan", err)
	}
	qa, _ = e.db.Queue(ctx, ta)
	var cloud []string
	for _, f := range qa {
		if f.Source == "aws" {
			cloud = append(cloud, f.Status+" "+f.Client+" "+f.Current+"->"+f.Target)
		}
	}
	want := []string{"affected acm-api ec256->ec384", "affected acm-api ec256->ec384", "change elb-api ELBSecurityPolicy-TLS13-1-2-Res-2021-06->ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}
	for _, w := range want {
		if !slices.Contains(cloud, w) {
			t.Fatalf("cloud findings %q lack %q", cloud, w)
		}
	}
	// Tenant B naming A's role gets its own external identifier, which A's
	// role does not trust.
	tbConn, _ := e.db.AddAWSConnection(ctx, tb, role)
	if tbConn.ExternalID == ext[1] {
		t.Fatal("external identifier reused")
	}
	e.db.Enqueue(ctx, tb, "scan.cloud", tbConn.ID+"/initial", cloudPayload{Connection: tbConn.ID, Regions: []string{"eu-west-1"}})
	e.p.RunOnce(ctx, []string{"scan.cloud"})
	qb, _ = e.db.Queue(ctx, tb)
	for _, f := range qb {
		if f.Source == "aws" {
			t.Fatalf("tenant B got A's cloud findings: %+v", f)
		}
	}
	t.Logf("cloud findings: %q", cloud)

	// A change whose file moved on since the scan is marked stale and opens
	// nothing; the next scan plans it again.
	var other store.Finding
	var ch *store.Change
	for _, f := range qa {
		if c2, _ := e.db.ChangeForFinding(ctx, ta, f.ID); f.Source == "repo" && c2 != nil && c2.Status == "verified" {
			other, ch = f, c2
			break
		}
	}
	if ch == nil {
		t.Fatal("no second verified change")
	}
	var loc struct{ File string }
	json.Unmarshal(other.Location, &loc)
	e.gh.PushHuman("acme/infra", "main", loc.File, "# rewritten by hand\n")
	if err := e.p.RequestPR(ctx, ta, ch.ID); err != nil {
		t.Fatal(err)
	}
	e.drain()
	if after, _ := e.db.ChangeByID(ctx, ta, ch.ID); after.Status != "stale" || len(repo.PRs) != 1 {
		t.Fatalf("stale change: %s, %d pull requests", after.Status, len(repo.PRs))
	}
}
