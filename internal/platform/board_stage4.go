package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/pki"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// Stage 4 pages: the PKI graph and its moves, and the evidence chain with
// its signed heads, exports and the planner's switch and counts.

func (b *Board) stage4Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /t/{tenant}/pki", b.pkiPage)
	mux.HandleFunc("POST /t/{tenant}/pki/start", b.pkiStart)
	mux.HandleFunc("POST /t/{tenant}/pki/readiness", b.pkiReadiness)
	mux.HandleFunc("GET /t/{tenant}/pki/{id}", b.pkiPlanPage)
	mux.HandleFunc("POST /t/{tenant}/pki/{id}/{action}", b.pkiAction)
	mux.HandleFunc("GET /t/{tenant}/evidence", b.evidencePage)
	mux.HandleFunc("POST /t/{tenant}/evidence/export", b.requestExport)
	mux.HandleFunc("GET /t/{tenant}/evidence/export.zip", b.exportZip)
	mux.HandleFunc("POST /t/{tenant}/planner", b.setPlanner)
	mux.HandleFunc("POST /t/{tenant}/f/{id}/plan", b.requestPlan)
}

func (b *Board) fail(w http.ResponseWriter, s session, t string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, store.ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		pg := b.page(s, t, "Not done")
		pg.Content = sentence(err.Error())
		render(w, http.StatusBadRequest, errorPage, pg)
	}
}

// --- PKI ---------------------------------------------------------------

func (b *Board) pkiPage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	v, err := b.P.PKIView(ctx, t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	plans, _ := b.P.DB.PKIPlans(ctx, t)
	type planRow struct {
		store.PKIPlan
		P pki.Plan
	}
	var rows []planRow
	for _, p := range plans {
		var pl pki.Plan
		json.Unmarshal(p.Plan, &pl)
		rows = append(rows, planRow{p, pl})
	}
	var maxLife time.Duration
	for _, is := range v.Graph.Issuers {
		if is.MaxLife > maxLife {
			maxLife = is.MaxLife
		}
	}
	pg := b.page(s, t, "PKI")
	pg.Content = map[string]any{"V": v, "Plans": rows, "MaxLife": days(maxLife)}
	render(w, http.StatusOK, pkiPage, pg)
}

func days(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return fmt.Sprintf("%g", d.Hours()/24)
}

func parseDays(s string, unit time.Duration) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	var f float64
	if _, err := fmt.Sscanf(s, "%g", &f); err != nil || f < 0 || f > 3650 {
		return 0, fmt.Errorf("%q is not a number of days", s)
	}
	return time.Duration(f * float64(unit)), nil
}

func (b *Board) pkiStart(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	l, err1 := parseDays(f.Get("l_days"), 24*time.Hour)
	wd, err2 := parseDays(f.Get("w_days"), 24*time.Hour)
	sk, err3 := parseDays(f.Get("s_minutes"), time.Minute)
	if err := errors.Join(err1, err2, err3); err != nil {
		b.fail(w, s, t, err)
		return
	}
	id, err := b.P.StartMove(r.Context(), t, strings.TrimSpace(f.Get("anchor")), l, wd, sk, s.Login)
	if err != nil {
		b.fail(w, s, t, err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/pki/"+id, http.StatusSeeOther)
}

func (b *Board) pkiReadiness(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	through := f.Get("through")
	if through != "running-process" && through != "fresh-process" && through != "lab" {
		b.fail(w, s, t, errors.New("choose how the test ran"))
		return
	}
	v, err := b.P.PKIView(r.Context(), t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	wl := f.Get("workload")
	known := false
	for _, x := range v.Graph.Workloads {
		known = known || x.ID == wl
	}
	if !known {
		b.fail(w, s, t, fmt.Errorf("no relying party %q in the scanned repositories", wl))
		return
	}
	detail := strings.TrimSpace(f.Get("detail"))
	if len(detail) > 500 {
		detail = detail[:500]
	}
	if err := b.P.DB.SetReadiness(r.Context(), t, store.Readiness{Workload: wl, OK: f.Get("ok") == "yes", Through: through, Detail: detail,
		SetBy: s.Login, SetAt: b.P.now()}); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/pki", http.StatusSeeOther)
}

func (b *Board) pkiPlanPage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	m, err := b.P.loadMove(ctx, t, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	v, _ := b.P.PKIView(ctx, t)
	type chRow struct {
		ID, Kind          string
		Distributed       *time.Time
		Old, New, Visible bool
	}
	var chans []chRow
	for _, id := range m.plan.Channels {
		c := chRow{ID: id, Kind: kindOf(v, id)}
		if at, ok := m.plan.Distributed[id]; ok {
			c.Distributed = &at
		}
		c.Old, c.Visible = v.carries(id, m.plan.Old)
		if m.plan.New != "" {
			c.New, _ = v.carries(id, m.plan.New)
		}
		chans = append(chans, c)
	}
	type wlRow struct {
		ID string
		A  *pki.Acceptance
	}
	var wls []wlRow
	for _, id := range m.plan.Workloads {
		row := wlRow{ID: id}
		if a, ok := m.plan.Accepted[id]; ok {
			row.A = &a
		}
		wls = append(wls, row)
	}
	recs, _ := b.P.DB.EvidenceWhere(ctx, t, "pki/"+m.row.ID+"/", "")
	type recRow struct {
		Seq  int
		At   time.Time
		What string
	}
	var hist []recRow
	for _, e := range recs {
		hist = append(hist, recRow{e.Seq, e.At, strings.TrimPrefix(e.Ref, "pki/"+m.row.ID+"/")})
	}
	gate := ""
	if m.plan.Step < pki.Done {
		probe := *m.plan
		if err := probe.Advance(b.P.now()); err != nil {
			gate = err.Error()
		}
	}
	var repos []string
	for repo := range v.ByRepo {
		repos = append(repos, repo)
	}
	sort.Strings(repos)
	content := map[string]any{"M": m.row, "P": m.plan, "Step": int(m.plan.Step), "StepName": m.plan.Step.String(), "Channels": chans,
		"Workloads": wls, "History": hist, "Gate": gate, "Rollback": m.plan.Rollback(), "Repos": repos, "GitHub": strings.TrimSuffix(b.OAuth.WebBase, "/")}
	if !m.plan.SwitchedAt.IsZero() {
		content["RetireAfter"] = m.plan.RetireAfter()
	}
	pg := b.page(s, t, "PKI move")
	pg.Content = content
	if r.URL.Query().Get("queued") != "" {
		pg.Flash = "Queued: the pull requests appear in the list below when the worker has opened them."
	}
	render(w, http.StatusOK, pkiPlanPage, pg)
}

func (b *Board) pkiAction(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.formN(w, r, 32<<10)
	if !ok {
		return
	}
	ctx := r.Context()
	id, f := r.PathValue("id"), r.PostForm
	var err error
	q := ""
	switch r.PathValue("action") {
	case "ca":
		err = b.P.RecordNewCA(ctx, t, id, f.Get("pem"), s.Login)
	case "accept":
		err = b.P.RecordAcceptance(ctx, t, id, f.Get("workload"), f.Get("through"), f.Get("ok") == "yes", strings.TrimSpace(f.Get("detail")), s.Login)
	case "advance":
		err = b.P.AdvanceMove(ctx, t, id, s.Login)
	case "attest":
		err = b.P.AttestChannel(ctx, t, id, f.Get("channel"), f.Get("what"), s.Login)
	case "switched":
		err = b.P.RecordSwitch(ctx, t, id, s.Login, "recorded on the board")
	case "distribute", "retire", "switch":
		err = b.P.RequestStep(ctx, t, pkiStepPayload{Plan: id, Action: r.PathValue("action"), Repo: f.Get("repo"), File: strings.TrimSpace(f.Get("file")),
			Certificate: strings.TrimSpace(f.Get("certificate")), Issuer: strings.TrimSpace(f.Get("issuer")), By: s.Login})
		q = "?queued=1"
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		b.fail(w, s, t, err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/pki/"+id+q, http.StatusSeeOther)
}

// --- Evidence ------------------------------------------------------------

type plannerOutcome struct {
	Pass     bool   `json:"pass"`
	Provider string `json:"provider"`
	Prompt   string `json:"prompt"`
	Note     string `json:"note"`
	Change   string `json:"change"`
	Checks   []struct {
		Property string `json:"property"`
		Pass     bool   `json:"pass"`
		Detail   string `json:"detail"`
	} `json:"checks"`
}

func parseOutcome(e store.ChainEntry) plannerOutcome {
	var r struct {
		Body plannerOutcome `json:"body"`
	}
	json.Unmarshal(e.Line, &r)
	return r.Body
}

func plannerSummary(e store.ChainEntry) string {
	o := parseOutcome(e)
	when := e.At.UTC().Format("2 Jan 2006 15:04") + " UTC"
	if o.Pass {
		return when + ": passed every check (" + o.Provider + "); the change is ready for a pull request."
	}
	for _, c := range o.Checks {
		if !c.Pass {
			return when + ": " + c.Property + " failed: " + c.Detail + "."
		}
	}
	if o.Note != "" {
		return when + ": " + sentence(strings.TrimSuffix(o.Note, ".")) + "."
	}
	return when + ": no change."
}

func (b *Board) evidencePage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	kinds, total, err := b.P.DB.ChainKinds(ctx, t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	heads, _ := b.P.DB.Heads(ctx, t, 30)
	exports, _ := b.P.DB.Exports(ctx, t)
	keys, _ := b.P.DB.EvidenceKeys(ctx)
	ps, _ := b.P.DB.Planner(ctx, t)
	outs, _ := b.P.DB.EvidenceWhere(ctx, t, "", "planner.plan")
	pass, byProvider := 0, map[string][2]int{}
	for _, e := range outs {
		o := parseOutcome(e)
		if o.Pass {
			pass++
		}
		if o.Provider != "" {
			n := byProvider[o.Provider+" · "+o.Prompt]
			n[0]++
			if o.Pass {
				n[1]++
			}
			byProvider[o.Provider+" · "+o.Prompt] = n
		}
	}
	calls, _ := b.P.DB.PlannerCalls(ctx, t, b.P.now().Add(-RefusalWindow))
	rates := map[string][2]int{}
	for _, c := range calls {
		n := rates[c.Provider]
		n[0]++
		if c.Refused {
			n[1]++
		}
		rates[c.Provider] = n
	}
	var names []string
	for n := range rates {
		names = append(names, n)
	}
	only, _, _ := b.P.TemplatesOnly(ctx, t, names)
	agentTotal, agentOpened, agentMerged, _ := b.P.DB.AgentChanges(ctx, t)
	var kindList []string
	for k := range kinds {
		kindList = append(kindList, k)
	}
	sort.Strings(kindList)
	pg := b.page(s, t, "Evidence")
	pg.Content = map[string]any{"Kinds": kinds, "KindList": kindList, "Total": total, "Heads": heads, "Exports": exports, "Keys": keys,
		"Planner": ps, "Outcomes": len(outs), "Pass": pass, "ByProvider": byProvider, "Rates": rates, "TemplatesOnly": only,
		"AgentTotal": agentTotal, "AgentOpened": agentOpened, "AgentMerged": agentMerged}
	switch r.URL.Query().Get("done") {
	case "export":
		pg.Flash = "Export queued: the worker signs a fresh head and writes the export to the evidence bucket, where it is kept 400 days under Object Lock."
	case "planner":
		pg.Flash = "Planner setting saved, and recorded in the evidence chain."
	}
	render(w, http.StatusOK, evidencePage, pg)
}

func (b *Board) requestExport(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.RequestExport(r.Context(), t, s.Login); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	b.P.audit(r.Context(), t, s.Login, "export.created", "evidence", map[string]any{"kind": "evidence package"}, withIP(r))
	http.Redirect(w, r, "/t/"+t+"/evidence?done=export", http.StatusSeeOther)
}

// exportZip serves the export under a signed head (the latest by default),
// built from the database: the web tier has the public keys there and no
// AWS credentials.
func (b *Board) exportZip(w http.ResponseWriter, r *http.Request) {
	_, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var h store.Head
	var err error
	if at := r.URL.Query().Get("at"); at != "" {
		var when time.Time
		if when, err = time.Parse(time.RFC3339, at); err != nil {
			http.Error(w, "bad time", http.StatusBadRequest)
			return
		}
		h, err = b.P.DB.HeadAt(ctx, t, when)
	} else {
		var hs []store.Head
		if hs, err = b.P.DB.Heads(ctx, t, 1); err == nil && len(hs) == 0 {
			err = store.ErrNotFound
		} else if err == nil {
			h = hs[0]
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "no signed head yet: heads are signed daily at 00:10 UTC", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	z, err := b.P.ExportZip(ctx, t, h)
	if err != nil {
		http.Error(w, "the export could not be built: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="evidence-%s-%d.zip"`, h.Head.At.Format("20060102T150405Z"), h.Head.Seq))
	w.Write(z)
}

func (b *Board) setPlanner(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	on := r.PostForm.Get("enabled") == "on"
	if on && r.PostForm.Get("consent") != "yes" {
		b.fail(w, s, t, errors.New("tick the box to confirm that files may be sent to the model providers"))
		return
	}
	if err := b.P.DB.SetPlanner(r.Context(), t, on, s.Login, b.P.now(), nil); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	b.P.audit(r.Context(), t, s.Login, "settings.changed", "model planner", map[string]any{"enabled": on}, withIP(r))
	http.Redirect(w, r, "/t/"+t+"/evidence?done=planner", http.StatusSeeOther)
}

func (b *Board) requestPlan(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.RequestPlan(r.Context(), t, r.PathValue("id"), s.Login); err != nil {
		b.fail(w, s, t, err)
		return
	}
	pg := b.page(s, t, "Planner queued")
	pg.Content = "The planner is working on it. The finding's page shows the outcome when it is done, usually within a few minutes."
	render(w, http.StatusAccepted, errorPage, pg)
}

var pkiPage = pageTemplate(`{{with .Content}}<h1>Internal PKI</h1>
<p class="muted">What the scanned repositories say about your certificate authorities, the certificates relying parties trust, how those
reach them, and which relying parties can take ML-DSA. A move to a new root or issuer runs in five steps whose gates keep every valid
certificate accepted; every step is a pull request you merge, and every step and acceptance is a record in the evidence chain.</p>
<div class="card"><dl><dt>Proposed algorithm</dt><dd><b>{{.V.Decision.Alg}}</b>{{if .V.Decision.Interim}} <span class="b warn">interim</span>{{end}}</dd>
<dt>Why</dt><dd>{{sentence .V.Decision.Reason}}.</dd>
{{if .V.Decision.Blockers}}<dt>Blockers</dt><dd><ul class="small">{{range .V.Decision.Blockers}}<li><code>{{.}}</code></li>{{end}}</ul></dd>{{end}}</dl>
<p class="muted small">ML-DSA is proposed only when every relying party has passed an acceptance test against an ML-DSA test hierarchy, recorded below.
Go 1.27 accepts ML-DSA chains from Go servers but not from OpenSSL servers (it leaves ML-DSA out of signature_algorithms_cert); Java 21 and
OpenSSL 3.0 refuse them; OpenSSL 3.5 and later accept them.</p></div>

{{if .Plans}}<h2>Moves</h2><table><tr><th>Started</th><th>Step</th><th>Algorithm</th><th>Old anchor</th><th>By</th></tr>
{{range .Plans}}<tr><td class="num"><a href="/t/{{$.Tenant}}/pki/{{.ID}}">{{.CreatedAt.UTC.Format "2 Jan 2006"}}</a></td><td>{{.Step}} · {{.P.Step}}</td>
<td>{{.P.Decision.Alg}}{{if .P.Decision.Interim}} (interim){{end}}</td><td><code class="small">{{printf "%.16s" .P.Old}}</code></td><td>{{.CreatedBy}}</td></tr>{{end}}</table>{{end}}

<h2>Certificate authorities</h2>{{if .V.Graph.Issuers}}<table><tr><th>Issuer</th><th>Kind</th><th>Key</th><th>Longest lifetime</th></tr>
{{range .V.Graph.Issuers}}<tr><td><code class="small">{{.ID}}</code>{{with .Note}}<div class="muted small">{{.}}</div>{{end}}</td><td>{{.Kind}}{{if .Root}} (root){{end}}</td>
<td><span class="b {{if eq .KeyAlg "unknown" "n/a"}}plain{{else}}warn{{end}}">{{.KeyAlg}}</span></td><td class="num">{{if .MaxLife}}{{human .MaxLife}}{{end}}</td></tr>{{end}}</table>
{{else}}<p class="muted">No CA configuration found yet: AWS Private CA and Vault in Terraform, cert-manager, step-ca.</p>{{end}}

<h2>Anchors</h2>{{if .V.Graph.Anchors}}<table><tr><th>Certificate</th><th>Key</th><th>Expires</th><th>Move its relying parties to a new hierarchy</th></tr>
{{range .V.Graph.Anchors}}<tr><td>{{.Subject}}<div class="muted small"><code>{{printf "%.16s" .SHA256}}</code> · {{.File}}</div></td><td>{{.KeyAlg}}</td>
<td class="num">{{.NotAfter.UTC.Format "2 Jan 2006"}}</td><td><form method="post" action="/t/{{$.Tenant}}/pki/start"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="anchor" value="{{.SHA256}}"><span class="small">L (days) <input type="text" name="l_days" value="{{$.Content.MaxLife}}" style="min-width:0;width:4.5rem">
W <input type="text" name="w_days" value="7" style="min-width:0;width:3rem"> S (min) <input type="text" name="s_minutes" value="5" style="min-width:0;width:3rem"></span>
<button class="quiet">Start a move</button></form></td></tr>{{end}}</table>
<p class="muted small">L is the longest lifetime the old hierarchy issues, W how long switching issuance takes, S the clock skew relying parties allow.
The old anchor can go W + L + S after issuance switches.</p>{{else}}<p class="muted">No CA certificates found in the repositories.</p>{{end}}

<h2>Channels</h2>{{if .V.Graph.Channels}}<table><tr><th>Channel</th><th>Kind</th><th>Carries</th></tr>
{{range .V.Graph.Channels}}<tr><td><code class="small">{{.ID}}</code>{{with .Target}}<div class="muted small">to {{.}}</div>{{end}}</td><td>{{.Kind}}</td>
<td class="small">{{range .Anchors}}<code>{{printf "%.12s" .}}</code> {{end}}{{range .Sources}}<div>{{.}}</div>{{end}}</td></tr>{{end}}</table>{{else}}<p class="muted">None found.</p>{{end}}

<h2>Relying parties</h2>{{if .V.Graph.Workloads}}<table><tr><th>Workload</th><th>Runtime</th><th>ML-DSA</th><th>Record an acceptance test</th></tr>
{{range .V.Graph.Workloads}}<tr><td><code class="small">{{.ID}}</code><div class="muted small">{{.Basis}}</div></td><td>{{.Runtime}}</td>
<td><span class="b {{if eq .MLDSA "yes"}}go{{else if eq .MLDSA "no"}}bad{{else}}warn{{end}}">{{.MLDSA}}</span></td>
<td><form method="post" action="/t/{{$.Tenant}}/pki/readiness"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="workload" value="{{.ID}}">
<select name="ok" style="min-width:0"><option value="yes">accepted</option><option value="no">refused</option></select>
<select name="through" style="min-width:0"><option value="fresh-process">fresh process</option><option value="running-process">running process</option><option value="lab">lab</option></select>
<input type="text" name="detail" placeholder="what was tested" style="min-width:12rem"> <button class="quiet">Record</button></form></td></tr>{{end}}</table>
<p class="muted small">Test each relying party against a test ML-DSA hierarchy (a server presenting an ML-DSA-44 chain, its root in the
relying party's trust store) before choosing ML-DSA for a move.</p>{{else}}<p class="muted">None found.</p>{{end}}{{end}}`)

var pkiPlanPage = pageTemplate(`{{with .Content}}<p><a href="/t/{{$.Tenant}}/pki">← PKI</a></p>
<h1>Move to a new {{.P.Decision.Alg}} hierarchy</h1>
<div class="card"><dl><dt>Step</dt><dd><b>{{.Step}} of 5 · {{.StepName}}</b></dd>
<dt>Algorithm</dt><dd>{{.P.Decision.Alg}}{{if .P.Decision.Interim}} (interim: {{.P.Decision.Reason}}){{end}}</dd>
<dt>Old anchor</dt><dd><code class="small">{{.P.Old}}</code></dd>
<dt>New anchor</dt><dd>{{if .P.New}}<code class="small">{{.P.New}}</code>{{else}}<span class="muted">not yet created</span>{{end}}</dd>
<dt>L, W, S</dt><dd>{{human .P.MaxLife}}, {{human .P.SwitchSpan}}, {{human .P.Skew}}</dd>
{{if not .P.SwitchedAt.IsZero}}<dt>Issuance switched</dt><dd>{{.P.SwitchedAt.UTC.Format "2 Jan 2006 15:04"}} UTC</dd>
<dt>Old anchor may go</dt><dd>{{.RetireAfter.UTC.Format "2 Jan 2006 15:04"}} UTC</dd>{{end}}
<dt>Started</dt><dd>{{.M.CreatedAt.UTC.Format "2 Jan 2006"}} by {{.M.CreatedBy}}</dd>
{{with .Gate}}<dt>Waiting for</dt><dd class="small">{{.}}</dd>{{end}}
<dt>To undo this step</dt><dd>{{sentence .Rollback}}.</dd></dl></div>

{{if eq .Step 1}}<h2>1. Create the new CA</h2><div class="card"><p>Create the CA with your own CA software or key store (AWS Private CA,
Vault, AD CS, step-ca) using <b>{{.P.Decision.Alg}}</b>, then paste its certificate. Nothing is distributed yet.</p>
<form method="post" action="{{.M.ID}}/ca"><input type="hidden" name="csrf" value="{{$.CSRF}}"><textarea name="pem" rows="8" cols="70" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
<p><button>Record the new CA</button></p></form></div>{{end}}

{{if eq .Step 2}}<h2>2. Distribute both anchors</h2><div class="card"><p>Open pull requests that add the new CA to every channel below and keep
the old one. A channel counts as distributed when a scan after the merge sees it carry both.</p>
<form method="post" action="{{.M.ID}}/distribute"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Open the distribution pull requests</button></form></div>{{end}}

{{if eq .Step 4}}<h2>4. Switch issuance</h2><div class="card"><p>Point each issuer at the new CA. For a cert-manager Certificate, the platform
opens the change; for AWS Private CA or Vault, change the issuer reference in Terraform. Record when issuance began to switch: retirement counts from then.</p>
<form method="post" action="{{.M.ID}}/switch"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label>Repository</label><select name="repo">{{range .Repos}}<option>{{.}}</option>{{end}}</select>
<label>File, Certificate and new issuer</label><input type="text" name="file" placeholder="k8s/issuers.yaml" style="min-width:14rem">
<input type="text" name="certificate" placeholder="payments-tls" style="min-width:10rem"> <input type="text" name="issuer" placeholder="corp-ca-2027" style="min-width:10rem">
<p><button class="quiet">Open the switch pull request</button></p></form>
{{if .P.SwitchedAt.IsZero}}<form method="post" action="{{.M.ID}}/switched"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Issuance has begun to switch</button></form>{{end}}</div>{{end}}

{{if eq .Step 5}}<h2>5. Retire the old anchor</h2><div class="card"><p>Every certificate the old hierarchy issued has expired. Open the pull
requests that remove the old anchor; the move is done when a scan sees no channel carry it.</p>
<form method="post" action="{{.M.ID}}/retire"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Open the removal pull requests</button></form></div>{{end}}

{{if and (lt .Step 6) (gt .Step 1)}}<p><form method="post" action="{{.M.ID}}/advance"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="quiet">Go to the next step if its gate is clear</button></form></p>{{end}}

<h2>Channels</h2><table><tr><th>Channel</th><th>Kind</th><th>Old</th><th>New</th><th>Distributed</th></tr>
{{range .Channels}}<tr><td><code class="small">{{.ID}}</code></td><td>{{.Kind}}</td>{{if .Visible}}<td>{{if .Old}}✓{{end}}</td><td>{{if .New}}✓{{end}}</td>{{else}}<td colspan="2" class="muted small">not in a repository</td>{{end}}
<td class="num small">{{with .Distributed}}{{.UTC.Format "2 Jan 2006 15:04"}}{{else}}{{if eq $.Content.Step 2}}<form method="post" action="{{$.Content.M.ID}}/attest">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="channel" value="{{.ID}}"><select name="what" style="min-width:0">
<option value="both">I checked: it carries both anchors</option><option value="unrelated">Not part of this move</option></select> <button class="quiet">Record</button></form>{{end}}{{end}}</td></tr>{{end}}</table>
<p class="muted small">A channel counts as distributed when a scan sees it carry both anchors. Where the repository cannot show it (a Bundle
fed from the cluster, an image that copies a file kept elsewhere), record what you checked; it goes into the evidence with your name.</p>

<h2>Relying parties</h2><table><tr><th>Workload</th><th>Acceptance</th>{{if or (eq .Step 2) (eq .Step 3)}}<th>Record</th>{{end}}</tr>
{{range .Workloads}}<tr><td><code class="small">{{.ID}}</code></td><td class="small">{{with .A}}<span class="b {{if .OK}}done{{else}}bad{{end}}">{{if .OK}}accepted{{else}}refused{{end}}</span>
through the {{.Through}}, {{.At.UTC.Format "2 Jan 15:04"}}{{with .Detail}}: {{.}}{{end}}{{else}}<span class="muted">none</span>{{end}}</td>
{{if or (eq $.Content.Step 2) (eq $.Content.Step 3)}}<td><form method="post" action="{{$.Content.M.ID}}/accept"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="workload" value="{{.ID}}">
<select name="ok" style="min-width:0"><option value="yes">accepted</option><option value="no">refused</option></select>
<select name="through" style="min-width:0"><option value="running-process">running process</option><option value="fresh-process">fresh process</option><option value="lab">lab</option></select>
<input type="text" name="detail" placeholder="handshake log, canary, test" style="min-width:12rem"> <button class="quiet">Record</button></form></td>{{end}}</tr>{{end}}</table>
<p class="muted small">Step 3 counts only acceptance through the running process, after the last distribution: many TLS stacks read their
trust store once, at start, so a file changed on disk proves nothing about a process that read it before.</p>

{{if .M.PRs}}<h2>Pull requests</h2><table><tr><th>Step</th><th>Repository</th><th>Pull request</th><th>Files</th><th>Merged</th></tr>
{{range .M.PRs}}<tr><td>{{.Step}}</td><td>{{.Repo}}</td><td><a href="{{$.Content.GitHub}}/{{.Repo}}/pull/{{.Number}}">#{{.Number}}</a></td>
<td class="small">{{range .Files}}<div><code>{{.}}</code></div>{{end}}</td><td class="num small">{{with .MergedAt}}{{.UTC.Format "2 Jan 15:04"}}{{end}}</td></tr>{{end}}</table>{{end}}

<h2>Evidence</h2><ul class="small">{{range .History}}<li>record {{.Seq}}, {{.At.UTC.Format "2 Jan 2006 15:04"}} UTC: {{.What}}</li>{{else}}<li class="muted">none yet</li>{{end}}</ul>{{end}}`)

var evidencePage = pageTemplate(`{{with .Content}}<h1>Evidence</h1>
<p class="muted">Every closed change, rotation stage, canary decision, PKI step and planner outcome is a record in one hash chain for
this organisation, checked by the database on every insert. Each day the chain's head is signed with ECDSA P-384 and ML-DSA-65 keys
held in KMS. An export holds the records, the signed head, both public keys, the CBOM and a verifier anyone can run.</p>
<div class="stats"><div class="stat"><b>{{.Total}}</b><span>records</span></div>{{range .KindList}}<div class="stat"><b>{{index $.Content.Kinds .}}</b><span>{{.}}</span></div>{{end}}</div>

<h2>Signed heads</h2>{{if .Heads}}<table><tr><th>Signed</th><th>Records</th><th>Hash</th><th>Export</th></tr>
{{range .Heads}}<tr><td class="num">{{.Head.At.UTC.Format "2 Jan 2006 15:04"}} UTC</td><td>{{.Head.Seq}}</td><td><code class="small">{{printf "%.24s" .Head.Hash}}…</code></td>
<td><a href="/t/{{$.Tenant}}/evidence/export.zip?at={{.Head.At.UTC.Format "2006-01-02T15:04:05Z07:00"}}">download</a></td></tr>{{end}}</table>
{{else}}<p class="muted">No head signed yet: heads are signed daily at 00:10 UTC once the chain has a record.</p>{{end}}
<p><form class="inline" method="post" action="/t/{{$.Tenant}}/evidence/export"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="quiet">Sign a head now and keep an export</button></form></p>
<p class="muted small">Check a download with <code>python3 verify.py &lt;directory&gt;</code> (Python with <code>cryptography</code> 47 or later),
and compare the key fingerprints it prints with these:</p>
{{if .Keys}}<table><tr><th>Key</th><th>SHA-256 of the public key</th></tr>{{range .Keys}}<tr><td>{{.Alg}}</td><td><code class="small">{{.Fingerprint}}</code></td></tr>{{end}}</table>{{end}}

{{if .Exports}}<h2>Exports kept</h2><table><tr><th>Written</th><th>Records</th><th>Object</th><th>Asked for by</th></tr>
{{range .Exports}}<tr><td class="num">{{.CreatedAt.UTC.Format "2 Jan 2006 15:04"}}</td><td>{{.Seq}}</td><td><code class="small">{{.ObjectKey}}</code> ({{.Bytes}} bytes)</td><td>{{.RequestedBy}}</td></tr>{{end}}</table>{{end}}

<h2>Planner</h2><div class="card"><p>The planner writes a change for a finding no template covers. It sends the finding's file, with secrets
redacted, to a model provider whose terms exclude training on customer data; a change is offered only if it touches that file alone,
changes at most 12 lines, applies exactly, and a re-scan clears the finding and finds nothing new. Its pull requests are labelled
<i>Written by an agent</i> and are merged only by you.</p>
<dl><dt>Status</dt><dd>{{if .Planner.Enabled}}<span class="b go">on</span>{{else}}<span class="b plain">off</span>{{end}}{{if .Planner.ChangedBy}}, set by {{.Planner.ChangedBy}} on {{.Planner.ChangedAt.UTC.Format "2 Jan 2006"}}{{end}}</dd>
{{if .TemplatesOnly}}<dt>Fallback</dt><dd><span class="b warn">templates only</span>: every provider declined more than half of its recent calls</dd>{{end}}
<dt>Attempts</dt><dd>{{.Outcomes}}, of which {{.Pass}} passed every check</dd>
<dt>Agent changes</dt><dd>{{.AgentTotal}} offered, {{.AgentOpened}} opened as pull requests, {{.AgentMerged}} merged; none is offered without passing</dd>
{{range $k, $v := .ByProvider}}<dt>{{$k}}</dt><dd>attempted {{index $v 0}}, passed {{index $v 1}}</dd>{{end}}
{{range $k, $v := .Rates}}<dt>{{$k}}, last 7 days</dt><dd>calls {{index $v 0}}, refused {{index $v 1}}</dd>{{end}}</dl>
<form method="post" action="/t/{{$.Tenant}}/planner"><input type="hidden" name="csrf" value="{{$.CSRF}}">
{{if .Planner.Enabled}}<input type="hidden" name="enabled" value="off"><p><button class="danger">Turn the planner off</button></p>
{{else}}<input type="hidden" name="enabled" value="on"><label><input type="checkbox" name="consent" value="yes"> Files of findings I ask the planner
about may be sent, redacted, to the model providers listed on the trust page</label><p><button>Turn the planner on</button></p>{{end}}</form></div>{{end}}`)
