package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
	"github.com/paymanprime/rotation_pqc/internal/redact"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

// RunOnce claims and runs one job of the given kinds; false if none.
func (p *Platform) RunOnce(ctx context.Context, kinds []string) (bool, error) {
	j, err := p.DB.Claim(ctx, kinds, 15*time.Minute)
	if err != nil || j == nil {
		return false, err
	}
	if err := p.dispatch(ctx, j); err != nil {
		if p.Log != nil {
			p.Log.Warn("job failed", "id", j.ID, "kind", j.Kind, "err", err)
		}
		return true, p.DB.Retry(ctx, j, err)
	}
	return true, p.DB.Done(ctx, j.ID)
}

// run runs a claimed job and records the outcome; it returns the job's
// own error, so a caller draining one kind can count failures.
func (p *Platform) run(ctx context.Context, j *store.Job) error {
	if err := p.dispatch(ctx, j); err != nil {
		if p.Log != nil {
			p.Log.Warn("job failed", "id", j.ID, "kind", j.Kind, "err", err)
		}
		if rerr := p.DB.Retry(ctx, j, err); rerr != nil {
			return rerr
		}
		return err
	}
	return p.DB.Done(ctx, j.ID)
}

func (p *Platform) dispatch(ctx context.Context, j *store.Job) (err error) {
	switch j.Kind {
	case "scan.repo":
		err = p.scanRepo(ctx, j)
	case "pr.open":
		err = p.openPR(ctx, j)
	case "scan.cloud":
		err = p.scanCloud(ctx, j)
	case "evidence.close":
		err = p.closeEvidence(ctx, j)
	case "probe.endpoint":
		err = p.probeEndpoint(ctx, j)
	case "tenant.purge":
		err = p.purge(ctx, j)
	case "canary.window":
		err = p.canaryWindow(ctx, j)
	case "rotation.stage":
		err = p.rotationStage(ctx, j)
	case "deploykey.replace":
		err = p.deployKeyJob(ctx, j)
	case "evidence.sign":
		err = p.evidenceSign(ctx, j)
	case "evidence.export":
		err = p.evidenceExport(ctx, j)
	case "pki.step":
		err = p.pkiStep(ctx, j)
	case "planner.plan":
		err = p.plannerPlan(ctx, j)
	case "gitlab.connect":
		err = p.gitlabConnect(ctx, j)
	case "gitlab.scan":
		err = p.gitlabScan(ctx, j)
	case "mr.open":
		err = p.openPR(ctx, j)
	case "resign.matrix":
		err = p.resignMatrix(ctx, j)
	case "region.redeliver":
		err = p.regionJob(ctx, j)
	case "audit.export":
		err = p.auditExport(ctx, j)
	case "cmk.rewrap":
		err = p.cmkRewrap(ctx, j)
	case "datakeys.plan":
		err = p.planSOPS(ctx, j)
	default:
		err = fmt.Errorf("no handler for %s", j.Kind)
	}
	return err
}

func (p *Platform) scanRepo(ctx context.Context, j *store.Job) error {
	var sp scanPayload
	if err := json.Unmarshal(j.Payload, &sp); err != nil {
		return err
	}
	// GitHub refuses tokens for a suspended or deleted installation, and a
	// repository taken out of the installation is no longer ours to read:
	// such jobs end without doing anything.
	if ok, err := p.DB.InstallationUsable(ctx, j.Tenant, sp.Installation); err != nil || !ok {
		return err
	}
	if _, live, err := p.DB.RepoByID(ctx, j.Tenant, sp.RepoID); err != nil || !live {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	archive, ref, err := p.fetchArchive(ctx, j.Tenant, sp)
	if err != nil {
		return err
	}
	in, err := p.scanInput(ctx, j.Tenant, sp.RepoID)
	if err != nil {
		return err
	}
	res, err := p.Sandbox.Scan(ctx, archive, in)
	if err != nil {
		return err
	}
	if err := p.savePKI(ctx, j.Tenant, sp, ref, res.PKI); err != nil {
		return err
	}
	return p.recordScan(ctx, j.Tenant, sp, ref, res)
}

// changeBlob is what a planned change keeps beside its database row: the
// files in full, for opening the pull or merge request later.
type changeBlob struct {
	Repo     scanPayload
	Files    []scanjob.File
	Commands []string
	Notes    []string
	Finding  scanjob.Finding
}

// repoFID is a GitHub repository's finding identifier as stored: the
// collector's identifier names the file and what is in it, not the
// repository, so it carries the repository's ID, and two repositories with
// the same file stay two findings.
func repoFID(repo int64, fid string) string { return fmt.Sprintf("r%d-%s", repo, fid) }

// recordScan stores a scan's findings and planned changes. A finding's
// identifier carries its repository's or GitLab project's ID, so two
// repositories with the same file stay two findings, and the branch names
// it.
func (p *Platform) recordScan(ctx context.Context, tenant string, sp scanPayload, ref string, res scanjob.Result) error {
	source, fidOf := "repo", func(fid string) string { return repoFID(sp.RepoID, fid) }
	repoName := sp.Owner + "/" + sp.Repo
	if sp.Source == "gitlab" {
		source, fidOf = "gitlab", func(fid string) string { return fmt.Sprintf("p%d-%s", sp.RepoID, fid) }
		repoName = sp.Repo
	}
	var fs []store.Finding
	byFID := map[string]scanjob.Finding{}
	for _, f := range res.Findings {
		byFID[f.FID] = f
		l := map[string]any{"repo": repoName, "file": f.File, "line": f.Line, "subject": f.Subject}
		if sp.Web != "" {
			l["web"] = sp.Web
		}
		loc, _ := json.Marshal(l)
		det, _ := json.Marshal(map[string]string{"reason": f.Reason, "check": f.Check})
		fs = append(fs, store.Finding{FID: fidOf(f.FID), Surface: f.Surface, Rule: orDash(f.Rule), Client: f.Client, Location: loc,
			Current: f.Current, Target: f.Target, Status: f.Status, Due: f.Due, Detail: det})
	}
	if err := p.DB.SaveScanFrom(ctx, tenant, source, sp.RepoID, ref, fs, p.now()); err != nil {
		return err
	}
	queue, err := p.DB.Queue(ctx, tenant)
	if err != nil {
		return err
	}
	ids := map[string]string{}
	for _, f := range queue {
		if f.Source == source {
			ids[f.FID] = f.ID
		}
	}
	for _, c := range res.Changes {
		fid, ok := ids[fidOf(c.FID)]
		if !ok {
			continue
		}
		status := "verified"
		if !c.Pass {
			status = "failed"
		}
		checks := c.Results
		var cited string
		if strings.HasPrefix(c.Template, "kex/") {
			var labResults []verify.Result
			var ok bool
			labResults, cited, ok = p.labFor(c.Template, c.Server)
			checks = append(checks, labResults...)
			if !ok && status == "verified" {
				status = "unverified"
			}
		}
		results, _ := json.Marshal(checks)
		type fileMeta struct {
			Path, BeforeSHA256, AfterSHA256 string
		}
		var metas []fileMeta
		var diff strings.Builder
		for _, f := range c.Files {
			metas = append(metas, fileMeta{f.Path, f.BeforeSHA256, f.AfterSHA256})
			diff.WriteString(f.Diff)
		}
		files, _ := json.Marshal(metas)
		id, err := p.DB.SaveChange(ctx, tenant, store.Change{FindingID: fid, Template: c.Template, Branch: "autopilot/" + fidOf(c.FID),
			Status: status, Results: results, Diff: diff.String(), Files: files, Server: c.Server, LabRun: cited})
		if err != nil {
			return err
		}
		body, _ := json.Marshal(changeBlob{sp, c.Files, c.Commands, c.Notes, byFID[c.FID]})
		if err := p.Blobs.Put(ctx, tenant+"/"+id, body); err != nil {
			return err
		}
	}
	return nil
}

// fetchArchive downloads a repository's tarball at a ref ("HEAD" is the
// default branch's tip, which it also records). The worker holds the token
// and moves bytes; it never unpacks them.
func (p *Platform) fetchArchive(ctx context.Context, tenant string, sp scanPayload) ([]byte, string, error) {
	c := p.Broker.Client(ghapp.ScanScope(sp.Installation, sp.Repo))
	ref := sp.Ref
	if ref == "HEAD" || ref == "" {
		var meta struct {
			DefaultBranch string `json:"default_branch"`
		}
		if err := c.Do(ctx, http.MethodGet, "/repos/"+sp.Owner+"/"+sp.Repo, nil, &meta); err != nil {
			return nil, "", err
		}
		if err := p.DB.SetDefaultBranch(ctx, tenant, sp.RepoID, meta.DefaultBranch); err != nil {
			return nil, "", err
		}
		var r struct {
			Object struct{ SHA string } `json:"object"`
		}
		if err := c.Do(ctx, http.MethodGet, "/repos/"+sp.Owner+"/"+sp.Repo+"/git/ref/heads/"+meta.DefaultBranch, nil, &r); err != nil {
			return nil, "", err
		}
		ref = r.Object.SHA
	}
	rc, err := c.GetRaw(ctx, "/repos/"+sp.Owner+"/"+sp.Repo+"/tarball/"+ref, p.Archive+1)
	if err != nil {
		return nil, "", err
	}
	archive, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		return nil, "", err
	}
	if int64(len(archive)) > p.Archive {
		return nil, "", fmt.Errorf("archive larger than %d bytes", p.Archive)
	}
	return archive, ref, nil
}

// scanInput is what the scan is told about the repository's build.
func (p *Platform) scanInput(ctx context.Context, tenant string, repo int64) (scanjob.Input, error) {
	facts, err := p.DB.Facts(ctx, tenant, repo)
	if err != nil {
		return scanjob.Input{}, err
	}
	return scanjob.Input{Now: p.now(), Margin: p.Margin,
		OpenSSL: kex.ParseOpenSSL(facts["openssl"]), SSH: kex.ParseOpenSSH(facts["openssh"]), Go: kex.ParseGoVersion(facts["go"])}, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// labFor returns the lab properties that stand behind a key-exchange
// template on a server version, as results citing the run, and whether a
// passing run exists. Without one the change is unverified.
func (p *Platform) labFor(template, server string) ([]verify.Result, string, bool) {
	var run labruns.Run
	ok := false
	if p.Labs != nil {
		run, ok = p.Labs.For(template, server)
	}
	if !ok {
		why := "no lab run of " + template + " on " + server
		if server == "unknown" || strings.Contains(server, ">=") {
			why += "; answer which version the server runs and the next scan looks again"
		}
		return []verify.Result{{Property: "V2 to V6 in the lab", Pass: false, Detail: "not run: " + why}}, "", false
	}
	var out []verify.Result
	for _, pr := range run.Properties {
		if pr.Name == "V8" && pr.Pass {
			continue // the scan's own V8 covers the change itself; the lab's is the rehearsal
		}
		r := verify.Result{Property: pr.Name + " (lab run " + run.ID + ")", Pass: pr.Pass, Detail: pr.Detail, Advisory: labruns.Advisory[pr.Name]}
		if pr.Name == "V8" {
			r.Property = "V8 rollback rehearsal (lab run " + run.ID + ")"
		}
		if !pr.Pass && len(pr.Failures) > 0 {
			r.Detail += ": " + strings.Join(pr.Failures, "; ")
		}
		out = append(out, r)
	}
	if !run.Fresh(p.now()) {
		out = append(out, verify.Result{Property: "Monthly rehearsal", Pass: false, Detail: fmt.Sprintf("lab run %s finished %s, more than %d days ago: "+
			"the template is offered again when the month's rehearsal has run and passed", run.ID, run.Finished.UTC().Format("2 Jan 2006"), int(labruns.MaxAge.Hours()/24))})
		return out, run.ID, false
	}
	return out, run.ID, run.Verifies()
}

// RequestPR is what the board calls when a person asks for a pull request.
func (p *Platform) RequestPR(ctx context.Context, tenant, change string) error {
	c, err := p.DB.ChangeByID(ctx, tenant, change)
	if err != nil {
		return err
	}
	if c.Status != "verified" && c.Status != "open" {
		return fmt.Errorf("change is %s", c.Status)
	}
	if strings.HasPrefix(c.Template, "kex/") && c.LabRun == "" {
		return fmt.Errorf("no lab run stands behind %s on %s", c.Template, c.Server)
	}
	kind := "pr.open"
	if f, err := p.DB.FindingByID(ctx, tenant, c.FindingID); err == nil && f.Source == "gitlab" {
		kind = "mr.open"
	}
	_, err = p.DB.Enqueue(ctx, tenant, kind, change, map[string]string{"change": change})
	return err
}

func (p *Platform) openPR(ctx context.Context, j *store.Job) error {
	var pl struct{ Change string }
	json.Unmarshal(j.Payload, &pl)
	c, err := p.DB.ChangeByID(ctx, j.Tenant, pl.Change)
	if err != nil {
		return err
	}
	if c.Status != "verified" && c.Status != "open" {
		return nil // superseded since it was asked for: merged, closed, or rescanned to another state
	}
	raw, err := p.Blobs.Get(ctx, j.Tenant+"/"+c.ID)
	if err != nil {
		return err
	}
	var b changeBlob
	if err := json.Unmarshal(raw, &b); err != nil {
		return err
	}
	if b.Repo.Source == "gitlab" {
		return p.openMR(ctx, j.Tenant, c, b)
	}
	if ok, err := p.DB.InstallationUsable(ctx, j.Tenant, b.Repo.Installation); err != nil || !ok {
		return err
	}
	req := ghapp.ChangeRequest{Owner: b.Repo.Owner, Repo: b.Repo.Repo, Branch: c.Branch, PriorCommit: c.CommitSHA,
		Title: Title(b.Finding), Body: Body(b.Finding, c, b.Commands, b.Notes), CommitMessage: "autopilot: " + Title(b.Finding)}
	if IsAgent(c.Template) {
		// The build plan's rule: an agent's change is labelled as such and
		// merged only by a person, after the same checks as a template's.
		req.Title = AgentLabel + ": " + req.Title
		req.CommitMessage = "autopilot (" + strings.ToLower(AgentLabel) + "): " + Title(b.Finding)
		req.Labels = []string{AgentLabel}
	}
	for _, f := range b.Files {
		req.Files = append(req.Files, ghapp.FileChange{Path: f.Path, BeforeSHA256: f.BeforeSHA256, After: f.After})
	}
	req.Check = checkRun(c)
	o, err := ghapp.OpenChange(ctx, p.Broker.Client(ghapp.ChangeScope(b.Repo.Installation, b.Repo.Repo)), req)
	switch {
	case errors.Is(err, ghapp.ErrStale):
		// Not retryable: the next scan plans the change again from the new files.
		return p.DB.ChangeStatus(ctx, j.Tenant, c.ID, "stale")
	case errors.Is(err, ghapp.ErrHuman), errors.Is(err, ghapp.ErrWorkflow):
		return p.DB.ChangeStatus(ctx, j.Tenant, c.ID, "blocked")
	case err != nil:
		return err
	}
	return p.DB.ChangeOpened(ctx, j.Tenant, c.ID, o.CommitSHA, o.PR)
}

// checkRun is the verification result posted with a change: a GitHub
// check run, or (its title and conclusion) a GitLab commit status.
func checkRun(c store.Change) *ghapp.CheckRun {
	var results []verify.Result
	json.Unmarshal(c.Results, &results)
	check := &ghapp.CheckRun{Name: "Rotation Autopilot verification", Conclusion: "success", Title: "Offline checks pass"}
	if IsAgent(c.Template) {
		check.Title = "Agent change: scope and re-scan checks pass"
	}
	if c.LabRun != "" {
		check.Title = "Offline checks and lab run " + c.LabRun + " pass"
	}
	var lines []string
	for _, r := range results {
		mark := "pass"
		switch {
		case !r.Pass && r.Advisory:
			mark = "ADVISORY"
			if check.Conclusion == "success" {
				check.Conclusion, check.Title = "neutral", "Checks pass; the lab names clients that downgrade under attack (V4)"
			}
		case !r.Pass:
			mark, check.Conclusion, check.Title = "FAIL", "failure", "An offline check failed"
		}
		lines = append(lines, fmt.Sprintf("- %s %s: %s", mark, r.Property, r.Detail))
	}
	check.Summary = strings.Join(lines, "\n")
	return check
}

// AgentLabel marks a change written by the planner, in the pull request's
// label, title and commit message.
const AgentLabel = "Written by an agent"

// IsAgent reports whether a change's template is the planner.
func IsAgent(template string) bool { return strings.HasPrefix(template, "agent/") }

// Title and Body compose the pull request. The body says why, what changes,
// what was checked and what was not, and what to run after merging.
func Title(f scanjob.Finding) string {
	switch f.Surface {
	case "cert":
		return fmt.Sprintf("Use %s keys for %s (Chrome P-256 CA deadline)", f.Target, f.Subject)
	case "ssh":
		return "Offer post-quantum SSH key exchange first: " + f.Subject
	case "data":
		return "Encrypt to post-quantum recipients only: " + f.Subject
	}
	return "Offer hybrid post-quantum TLS key exchange: " + f.Subject
}

func Body(f scanjob.Finding, c store.Change, commands, notes []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Why.** %s.", sentence(f.Reason))
	if f.Due != nil {
		fmt.Fprintf(&b, " Due by %s.", f.Due.UTC().Format("2 January 2006"))
	}
	fmt.Fprintf(&b, "\n\n**What changes.** `%s:%d` %s -> %s.\n\n**Checked.**\n", f.File, f.Line, f.Current, f.Target)
	var rs []struct {
		Property string
		Pass     bool
		Detail   string
	}
	json.Unmarshal(c.Results, &rs)
	for _, r := range rs {
		fmt.Fprintf(&b, "- %s: %s\n", r.Property, r.Detail)
	}
	if c.LabRun != "" {
		fmt.Fprintf(&b, "\nThe lab properties come from lab run `%s`: template `%s` on %s, against the peers that run lists.\n", c.LabRun, c.Template, c.Server)
	}
	b.WriteString("\n**Not checked.** Your own build and pipeline. Review the diff and your CI before merging.\n")
	if len(commands) > 0 {
		b.WriteString("\n**After merging and deploying, run:**\n```\n" + strings.Join(commands, "\n") + "\n```\n")
	}
	for _, n := range notes {
		b.WriteString("\nNote: " + strings.TrimSuffix(n, ".") + ".\n")
	}
	b.WriteString("\nRollback: revert this pull request. After the merge the platform keeps an evidence record of this change; where the finding names a public host name, it checks that host an hour after the merge and then daily for two weeks, and closes the record when the host serves the new setting.\n")
	out, _ := redact.String(b.String())
	return out
}

// sentence capitalises the first letter of a collector's reason.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
