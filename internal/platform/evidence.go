package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/evidence"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// Prober is the Stage 1 self-check: resolve a name, refuse private
// addresses, handshake on port 443 with a browser's offer and a classical
// one, and judge the chain. check.Checker is one.
type Prober interface {
	Check(ctx context.Context, host string) check.Report
}

// Labs finds the lab run behind a template on a server version.
type Labs interface {
	For(template, server string) (labruns.Run, bool)
	ByID(id string) (labruns.Run, bool)
}

type evidencePayload struct {
	Change   string    `json:"change"`
	Merge    string    `json:"merge,omitempty"`
	MergedAt time.Time `json:"merged_at"`
	PR       int       `json:"pr"`
}

type probePayload struct {
	Change string `json:"change"`
	N      int    `json:"n"` // 1 for the first probe
}

// closeEvidence writes the evidence record of a merged change. If the
// finding names a public host name, the record stays open and a probe is
// queued for an hour later; otherwise it closes now on the offline checks
// alone, and says so.
func (p *Platform) closeEvidence(ctx context.Context, j *store.Job) error {
	var pl evidencePayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	c, err := p.DB.ChangeByID(ctx, j.Tenant, pl.Change)
	if err != nil {
		return err
	}
	f, err := p.DB.FindingByID(ctx, j.Tenant, c.FindingID)
	if err != nil {
		return err
	}
	if _, err := p.DB.EvidenceFor(ctx, j.Tenant, c.ID); err == nil {
		return nil // written by an earlier attempt
	}
	var loc struct {
		Repo, File, Subject string
		Line                int
	}
	json.Unmarshal(f.Location, &loc)
	rec := evidence.Record{Schema: evidence.AppSchema, Repository: loc.Repo, Template: c.Template, LabRun: c.LabRun,
		Branch: c.Branch, PullRequest: c.PR, Commit: c.CommitSHA, MergeCommit: pl.Merge, MergedAt: pl.MergedAt.UTC(),
		Finding: evidence.AppFinding{FID: f.FID, Surface: f.Surface, Rule: f.Rule, Client: f.Client, File: loc.File, Line: loc.Line,
			Subject: loc.Subject, Current: f.Current, Target: f.Target, Status: f.Status, Due: f.Due}}
	if pl.PR != 0 {
		rec.PullRequest = pl.PR
	}
	var metas []struct{ Path, BeforeSHA256, AfterSHA256 string }
	json.Unmarshal(c.Files, &metas)
	for i, m := range metas {
		ef := evidence.File{Path: m.Path, BeforeSHA256: m.BeforeSHA256, AfterSHA256: m.AfterSHA256}
		if i == 0 {
			ef.Diff = c.Diff // the stored diff is redacted and covers every file
		}
		rec.Files = append(rec.Files, ef)
	}
	json.Unmarshal(c.Results, &rec.Checks)
	rec.ProbeHost = probeHost(f.Surface, loc.Subject)
	e := store.Evidence{ChangeID: c.ID, ProbeHost: rec.ProbeHost}
	switch {
	case rec.ProbeHost == "" || p.Prober == nil:
		rec.Close("not-probeable", p.now())
		e.Outcome, e.ClosedAt = rec.Outcome, rec.ClosedAt
	default:
		rec.Seal()
		if _, err := p.DB.EnqueueAfter(ctx, j.Tenant, "probe.endpoint", c.ID+"/1", probePayload{c.ID, 1}, FirstProbeAfter); err != nil {
			return err
		}
	}
	e.Record, _ = json.Marshal(rec)
	e.Digest = rec.Digest
	return p.DB.SaveEvidence(ctx, j.Tenant, e)
}

// probeEndpoint looks at the host once. A certificate change closes when
// every served chain passes; a key-exchange change when the browser offer
// negotiates a hybrid group on every address. Until then it looks again
// daily, ProbeLimit times in all, and then closes as gave-up: the change is
// merged but the host does not show it, which is for a person to look at.
func (p *Platform) probeEndpoint(ctx context.Context, j *store.Job) error {
	var pl probePayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	e, err := p.DB.EvidenceFor(ctx, j.Tenant, pl.Change)
	if err != nil {
		return err
	}
	if e.ClosedAt != nil || p.Prober == nil {
		return nil
	}
	var rec evidence.Record
	if err := json.Unmarshal(e.Record, &rec); err != nil {
		return err
	}
	if !rec.Valid() {
		return fmt.Errorf("evidence for %s: digest does not match", pl.Change)
	}
	rep := p.Prober.Check(ctx, rec.ProbeHost)
	pr := evidence.Probe{CheckedAt: rep.CheckedAt, Verdict: rep.Verdict, PQ: rep.PQ, Problem: rep.Problem, Addresses: len(rep.Addresses)}
	switch rec.Finding.Surface {
	case "cert":
		pr.Closes = rep.Problem == "" && rep.Verdict == "pass"
	default:
		pr.Closes = rep.Problem == "" && rep.PQ == "yes"
	}
	rec.Probes = append(rec.Probes, pr)
	e.Probes = len(rec.Probes)
	switch {
	case pr.Closes:
		rec.Close("pass", p.now())
	case pl.N >= ProbeLimit:
		rec.Close("gave-up", p.now())
	default:
		rec.Seal()
		if _, err := p.DB.EnqueueAfter(ctx, j.Tenant, "probe.endpoint", fmt.Sprintf("%s/%d", pl.Change, pl.N+1),
			probePayload{pl.Change, pl.N + 1}, ProbeEvery); err != nil {
			return err
		}
	}
	e.Outcome, e.ClosedAt = rec.Outcome, rec.ClosedAt
	e.Record, _ = json.Marshal(rec)
	e.Digest = rec.Digest
	return p.DB.SaveEvidence(ctx, j.Tenant, e)
}

var (
	reHost   = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	fileExts = map[string]bool{"conf": true, "yaml": true, "yml": true, "json": true, "tf": true, "go": true, "txt": true,
		"pem": true, "crt": true, "key": true, "toml": true, "ini": true, "local": true, "internal": true, "test": true,
		"invalid": true, "localhost": true, "example": true, "lan": true, "home": true, "corp": true}
)

// probeHost picks the name to check after merge: the first name a
// certificate covers that is not a wildcard, or for key exchange the
// server name in the finding's subject. Names under reserved or internal
// suffixes are not probed; the prober refuses private addresses anyway.
func probeHost(surface, subject string) string {
	if surface == "ssh" {
		return "" // the Stage 1 prober speaks TLS only
	}
	var words []string
	if surface == "cert" {
		words = strings.Split(subject, ",")
	} else {
		words = strings.Fields(subject)
	}
	for _, w := range words {
		w = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(w), "."))
		w = strings.TrimPrefix(w, "cn=")
		if strings.HasPrefix(w, "*.") || len(w) > 253 || !reHost.MatchString(w) {
			continue
		}
		if fileExts[w[strings.LastIndex(w, ".")+1:]] {
			continue
		}
		return w
	}
	return ""
}

// purge deletes a tenant's data once the App has been uninstalled for
// PurgeAfter, unless it was installed again meanwhile.
func (p *Platform) purge(ctx context.Context, j *store.Job) error {
	purged, err := p.DB.PurgeTenant(ctx, j.Tenant)
	if err == nil && p.Log != nil {
		p.Log.Info("tenant purge", "tenant", j.Tenant, "purged", purged)
	}
	return err
}
