package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/planner"
	"github.com/paymanprime/rotation_pqc/internal/redact"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

// The planner (S2.9) in the worker. A person asks for it on a finding no
// template covers; the worker reads the finding's file through the scan
// sandbox, asks the model gateway for a diff, applies it exactly, and has
// the sandbox scan the changed tree. Only a change that passes the scope
// rule and the re-scan becomes a change a person may turn into a pull
// request, labelled as written by an agent. Every outcome, pass or fail,
// is a record in the evidence chain; every model call is recorded.

// Gateways is the worker's model configuration.
type Gateways struct {
	Providers []planner.Provider
	// The board shows "templates only" and the worker stops asking when
	// every provider refused more than Limit of at least Min calls over
	// Window.
	Limit  float64
	Min    int
	Window time.Duration
}

// Defaults for the templates-only fallback.
const (
	RefusalLimit  = 0.5
	RefusalMin    = 10
	RefusalWindow = 7 * 24 * time.Hour
)

type planPayload struct {
	Finding string `json:"finding"`
	By      string `json:"by"`
}

// ErrPlannerOff: the tenant has not turned the planner on.
var ErrPlannerOff = errors.New("the planner is off for this organisation: turn it on from the Evidence page first")

// Plannable says whether a finding is the kind the planner may try: a
// repository finding with something to change and no template's change.
func Plannable(f store.Finding, c *store.Change) (bool, string) {
	switch {
	case f.Source != "repo":
		return false, "the planner changes files in repositories only"
	case f.Status == "compliant" || f.Status == "unknown":
		return false, "nothing to change"
	case f.Surface == "pki":
		return false, "a CA moves through the PKI playbook, not one edit"
	case c != nil && !IsAgent(c.Template) && c.Status != "failed" && c.Status != "stale":
		return false, "a template already covers this finding"
	}
	return true, ""
}

// RequestPlan queues the planner for a finding.
func (p *Platform) RequestPlan(ctx context.Context, tenant, finding, by string) error {
	s, err := p.DB.Planner(ctx, tenant)
	if err != nil {
		return err
	}
	if !s.Enabled {
		return ErrPlannerOff
	}
	f, err := p.DB.FindingByID(ctx, tenant, finding)
	if err != nil {
		return err
	}
	c, _ := p.DB.ChangeForFinding(ctx, tenant, f.ID)
	if ok, why := Plannable(f, c); !ok {
		return errors.New(why)
	}
	_, err = p.DB.Enqueue(ctx, tenant, "planner.plan", f.ID+"/"+p.now().UTC().Format(time.RFC3339), planPayload{f.ID, by})
	return err
}

// TemplatesOnly reports whether every provider has refused too often
// lately, from the stored call records.
func (p *Platform) TemplatesOnly(ctx context.Context, tenant string, providers []string) (bool, map[string][2]int, error) {
	since := p.now().Add(-RefusalWindow)
	calls, err := p.DB.PlannerCalls(ctx, tenant, since)
	if err != nil {
		return false, nil, err
	}
	by := map[string][2]int{} // provider -> calls, refusals
	for _, c := range calls {
		n := by[c.Provider]
		n[0]++
		if c.Refused {
			n[1]++
		}
		by[c.Provider] = n
	}
	if len(providers) == 0 {
		return false, by, nil
	}
	for _, name := range providers {
		n := by[name]
		if n[0] < RefusalMin || float64(n[1]) <= RefusalLimit*float64(n[0]) {
			return false, by, nil
		}
	}
	return true, by, nil
}

func (p *Platform) plannerPlan(ctx context.Context, j *store.Job) error {
	var pl planPayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	ref := "planner/" + pl.Finding + "/" + fmt.Sprint(j.ID)
	if _, err := p.DB.EvidenceByRef(ctx, j.Tenant, ref); err == nil {
		return nil // done by an earlier attempt
	}
	s, err := p.DB.Planner(ctx, j.Tenant)
	if err != nil || !s.Enabled {
		return err // turned off since it was asked for: nothing leaves
	}
	f, err := p.DB.FindingByID(ctx, j.Tenant, pl.Finding)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	var loc struct{ Repo, File, Subject string }
	json.Unmarshal(f.Location, &loc)
	outcome := func(o planner.Outcome, change string) error {
		_, err := p.DB.AppendEvidence(ctx, j.Tenant, "planner.plan", ref, p.now(), map[string]any{
			"finding": f.FID, "rule": f.Rule, "repo": loc.Repo, "file": loc.File, "provider": o.Provider,
			"prompt": planner.PlanPrompt.Version(), "checks": o.Checks, "pass": o.Pass, "note": o.Note, "diff": redacted(o.Diff),
			"change": change, "requested_by": pl.By})
		return err
	}
	var names []string
	if p.Planner != nil {
		for _, pr := range p.Planner.Providers {
			names = append(names, pr.Name())
		}
	}
	if len(names) == 0 {
		return outcome(planner.Outcome{Note: "no model provider is configured"}, "")
	}
	if only, _, err := p.TemplatesOnly(ctx, j.Tenant, names); err != nil {
		return err
	} else if only {
		return outcome(planner.Outcome{Note: planner.ErrAllDeclined.Error()}, "")
	}
	repo, live, err := p.DB.RepoByID(ctx, j.Tenant, f.RepoID)
	if err != nil || !live {
		return err
	}
	if ok, err := p.DB.InstallationUsable(ctx, j.Tenant, repo.Installation); err != nil || !ok {
		return err
	}
	owner, name, _ := strings.Cut(repo.FullName, "/")
	sp := scanPayload{Installation: repo.Installation, RepoID: repo.ID, Owner: owner, Repo: name, Ref: "HEAD"}
	archive, sha, err := p.fetchArchive(ctx, j.Tenant, sp)
	if err != nil {
		return err
	}
	sp.Ref = sha
	in, err := p.scanInput(ctx, j.Tenant, repo.ID)
	if err != nil {
		return err
	}
	first := in
	first.Extract = []string{loc.File}
	before, err := p.Sandbox.Scan(ctx, archive, first)
	if err != nil {
		return err
	}
	var sf *scanjob.Finding
	for i := range before.Findings {
		if repoFID(repo.ID, before.Findings[i].FID) == f.FID {
			sf = &before.Findings[i]
		}
	}
	content, ok := before.Extracted[loc.File]
	switch {
	case sf == nil:
		return outcome(planner.Outcome{Note: "the finding is no longer reported at " + short(sha)}, "")
	case !ok:
		return outcome(planner.Outcome{Note: "the file could not be read: " + strings.Join(before.Problems, "; ")}, "")
	}
	gw := &planner.Gateway{Providers: p.Planner.Providers, Now: p.now}
	pln := &planner.Planner{G: gw, Input: in}
	o := pln.Plan(ctx, planner.Task{ID: f.ID, Finding: *sf, Content: content, Before: before.Findings,
		Rescan: func(ctx context.Context, path, after string) (scanjob.Result, error) {
			again := in
			again.Overrides = map[string]string{path: after}
			return p.Sandbox.Scan(ctx, archive, again)
		}})
	calls := make([]store.PlannerCall, 0, len(gw.Calls))
	for _, c := range gw.Calls {
		calls = append(calls, store.PlannerCall{At: c.At, Provider: c.Provider, Prompt: c.Prompt, InputTokens: c.InputTokens,
			OutputTokens: c.OutputTokens, Latency: c.Latency, Refused: c.Refused, Error: c.Error, Redactions: c.Redactions})
	}
	if err := p.DB.AddPlannerCalls(ctx, j.Tenant, calls); err != nil {
		return err
	}
	if !o.Pass {
		return outcome(o, "")
	}
	// A change that passed: stored like a template's, for a person to
	// turn into a pull request.
	after, err := planner.Apply(map[string]string{loc.File: content}, o.Diff)
	if err != nil {
		return err // cannot happen: Plan applied the same diff
	}
	file := scanjob.File{Path: loc.File, BeforeSHA256: sha256hex(content), AfterSHA256: sha256hex(after[loc.File]), After: after[loc.File],
		Diff: redacted(verify.Unified(loc.File, content, after[loc.File]))}
	results, _ := json.Marshal(append(o.Checks, verify.Result{Property: "Author", Pass: true,
		Detail: fmt.Sprintf("%s, %s, prompt %s", AgentLabel, o.Provider, planner.PlanPrompt.Version())}))
	files, _ := json.Marshal([]map[string]string{{"Path": file.Path, "BeforeSHA256": file.BeforeSHA256, "AfterSHA256": file.AfterSHA256}})
	id, err := p.DB.SaveChange(ctx, j.Tenant, store.Change{FindingID: f.ID, Template: "agent/" + planner.PlanPrompt.ID, Branch: "autopilot/agent-" + shortFID(f.FID),
		Status: "verified", Results: results, Diff: file.Diff, Files: files})
	if err != nil {
		return err
	}
	body, _ := json.Marshal(struct {
		Repo     scanPayload
		Files    []scanjob.File
		Commands []string
		Notes    []string
		Finding  scanjob.Finding
	}{sp, []scanjob.File{file}, nil, []string{o.Note}, *sf})
	if err := p.Blobs.Put(ctx, j.Tenant+"/"+id, body); err != nil {
		return err
	}
	return outcome(o, id)
}

func redacted(s string) string { out, _ := redact.String(s); return out }

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// shortFID makes a branch-safe name from a finding id.
func shortFID(fid string) string {
	h := sha256hex(fid)
	return h[:16]
}
