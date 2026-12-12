package platform

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
)

// TestBoardSnapshots writes the board's pages, as a signed-in user sees
// them, to BOARD_SNAPSHOT_DIR for a look in a browser. It is skipped
// unless that is set.
func TestBoardSnapshots(t *testing.T) {
	dir := os.Getenv("BOARD_SNAPSHOT_DIR")
	if dir == "" {
		t.Skip("BOARD_SNAPSHOT_DIR not set")
	}
	e := setup(t)
	ctx := context.Background()
	e.gh.UserInsts[501] = []int64{7, 8}
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	e.hook("installation", "d-2", installation(8, "globex", 80, "web"))
	e.runAll()
	ta, _ := e.db.InstallationTenant(ctx, 7)
	browser, resp := e.signIn(501)
	resp.Body.Close()
	save := func(name, path string) string {
		_, page := get(t, browser, e.srv.URL+path)
		os.WriteFile(filepath.Join(dir, name+".html"), []byte(page), 0o644)
		return page
	}
	var api, gov string
	for _, f := range e.findings(ta, "nginx") {
		if strings.Contains(string(f.Location), "api.example.com") {
			api = f.ID
		}
		if strings.Contains(string(f.Location), "gov.example.com") {
			gov = f.ID
		}
	}
	save("2-finding-assisted", "/t/"+ta+"/f/"+api)
	e.p.Answer(ctx, ta, api, "OpenSSL 3.5.1", "alice")
	e.runAll()
	save("3-finding-unverified", "/t/"+ta+"/f/"+gov)
	run := sealedRun("2026-12-10.nginx-1.openssl-3.5.lab", "kex/nginx@1", "openssl 3.5", true)
	reg, _ := labruns.New([]labruns.Run{run})
	e.p.Labs = reg
	e.db.Enqueue(ctx, ta, "scan.repo", "70/snap", scanPayload{Installation: 7, RepoID: 70, Owner: "acme", Repo: "infra", Ref: "HEAD"})
	e.runAll()
	c, _ := e.db.ChangeForFinding(ctx, ta, api)
	e.p.RequestPR(ctx, ta, c.ID)
	e.runAll()
	save("4-finding-open", "/t/"+ta+"/f/"+api)
	*c, _ = e.db.ChangeByID(ctx, ta, c.ID)
	e.p.Prober = &fakeProber{answers: []check.Report{{Verdict: "pass", PQ: "yes"}}}
	e.hook("pull_request", "m", map[string]any{"action": "closed", "installation": map[string]any{"id": 7},
		"pull_request": map[string]any{"number": c.PR, "merged": true, "merge_commit_sha": "4f1c", "head": map[string]any{"ref": c.Branch}}})
	e.runAll()
	e.advance("probe.endpoint")
	e.runAll()
	save("5-finding-merged", "/t/"+ta+"/f/"+api)
	page := save("1-queue", "/t/"+ta+"/")
	csrf := reCSRF.FindStringSubmatch(page)[1]
	_, _, aws := post(t, browser, e.srv.URL+"/t/"+ta+"/aws", url.Values{"csrf": {csrf}, "role_arn": {"arn:aws:iam::111122223333:role/rotation-autopilot-read"}, "regions": {"us-east-1, eu-west-1"}})
	os.WriteFile(filepath.Join(dir, "6-aws.html"), []byte(aws), 0o644)
	if m := regexp.MustCompile(`action="(/t/[^"]+/scan)"`).FindStringSubmatch(aws); m == nil {
		t.Error("the AWS page's scan form does not name its connection")
	} else if code, _, _ := post(t, browser, e.srv.URL+m[1], url.Values{"csrf": {csrf}}); code != 200 {
		t.Errorf("scan now from the AWS page: %d", code)
	}
	save("1-queue", "/t/"+ta+"/")
	_, signin := get(t, &http.Client{}, e.srv.URL+"/")
	os.WriteFile(filepath.Join(dir, "0-sign-in.html"), []byte(signin), 0o644)
	if m := regexp.MustCompile(`Switch to globex`).FindString(page); m == "" {
		t.Error("no tenant switch")
	}
}
