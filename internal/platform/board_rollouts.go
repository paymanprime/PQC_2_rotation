package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/canary"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/tokenkey"
)

// The Rollouts page: canaries watching changes being deployed, staged key
// rotations, and the deploy-key inventory.

func (b *Board) rolloutRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /t/{tenant}/rollouts", b.rollouts)
	mux.HandleFunc("GET /t/{tenant}/canary/{id}", b.canaryDetail)
	mux.HandleFunc("POST /t/{tenant}/c/{id}/canary", b.startCanary)
	mux.HandleFunc("POST /t/{tenant}/canary/{id}/next", b.nextStep)
	mux.HandleFunc("POST /t/{tenant}/canary/{id}/stop", b.stopCanary)
	mux.HandleFunc("POST /t/{tenant}/decision/{id}/judge", b.judge)
	mux.HandleFunc("GET /t/{tenant}/rotation/{id}", b.rotationDetail)
	mux.HandleFunc("POST /t/{tenant}/rotations/hostkey", b.startHostKey)
	mux.HandleFunc("POST /t/{tenant}/rotations/token", b.startToken)
	mux.HandleFunc("POST /t/{tenant}/rotation/{id}/{action}", b.rotationAction)
	mux.HandleFunc("POST /t/{tenant}/deploykeys/check", b.checkDeployKeys)
	mux.HandleFunc("POST /t/{tenant}/deploykeys/{repo}/{key}/replace", b.replaceDeployKey)
	mux.HandleFunc("GET /t/{tenant}/cbom.json", b.cbom)
}

type canaryRow struct {
	store.Canary
	Step, Steps int
	StepName    string
	FindingID   string
	Subject     string
}

func (b *Board) rollouts(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	cs, err := b.P.DB.Canaries(ctx, t, "")
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	var rows []canaryRow
	for _, c := range cs {
		var plan canaryPlan
		json.Unmarshal(c.Plan, &plan)
		row := canaryRow{Canary: c, Step: plan.At + 1, Steps: len(plan.Steps)}
		if plan.At < len(plan.Steps) {
			row.StepName = plan.Steps[plan.At].Name
		}
		if ch, err := b.P.DB.ChangeByID(ctx, t, c.ChangeID); err == nil {
			row.FindingID = ch.FindingID
			if f, err := b.P.DB.FindingByID(ctx, t, ch.FindingID); err == nil {
				row.Subject = where(f)
			}
		}
		rows = append(rows, row)
	}
	rots, _ := b.P.DB.Rotations(ctx, t)
	keys, _ := b.P.DB.DeployKeys(ctx, t)
	repos, _ := b.P.DB.Repos(ctx, t)
	runners, _ := b.P.DB.Runners(ctx, t)
	var live []string
	for _, x := range runners {
		if x.RevokedAt == nil {
			live = append(live, x.ID)
		}
	}
	pg := b.page(s, t, "Rollouts")
	pg.Content = map[string]any{"Canaries": rows, "Rotations": rots, "Keys": keys, "Repos": repos, "Runners": live}
	switch r.URL.Query().Get("done") {
	case "inventory":
		pg.Flash = "Deploy keys are being listed. This needs the App's administration permission (read); without it the list stays empty."
	}
	render(w, http.StatusOK, rolloutsPage, pg)
}

type decisionRow struct {
	store.CanaryDecision
	StepName string
	Classes  []classRow
}

type classRow struct {
	Class          string
	Canary, Contrl canary.Counts
}

func (b *Board) canaryDetail(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	c, spec, plan, err := b.P.loadCanary(ctx, t, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	ds, _ := b.P.DB.CanaryDecisions(ctx, t, c.ID)
	var drows []decisionRow
	for _, d := range ds {
		row := decisionRow{CanaryDecision: d}
		if d.Step < len(spec.Steps) {
			row.StepName = spec.Steps[d.Step].Name
		}
		var tot map[string][2]canary.Counts
		json.Unmarshal(d.Totals, &tot)
		for k, v := range tot {
			row.Classes = append(row.Classes, classRow{k, v[0], v[1]})
		}
		sort.Slice(row.Classes, func(i, j int) bool { return row.Classes[i].Class < row.Classes[j].Class })
		drows = append(drows, row)
	}
	windows := map[int]int{}
	for i := range spec.Steps {
		two, _ := b.P.DB.CanaryWindows(ctx, t, c.ID, i, false)
		soak, _ := b.P.DB.CanaryWindows(ctx, t, c.ID, i, true)
		windows[i] = len(two) + len(soak)
	}
	ch, _ := b.P.DB.ChangeByID(ctx, t, c.ChangeID)
	content := map[string]any{"C": c, "Spec": spec, "Plan": plan, "Decisions": drows, "Windows": windows, "FindingID": ch.FindingID,
		"Active": c.State == "marking" || c.State == "watching" || c.State == "soak" || c.State == "waiting", "Format": TapFormat}
	if c.State == "waiting" && plan.At < len(spec.Steps) {
		content["Next"] = spec.Steps[plan.At]
		content["Prev"] = spec.Steps[max(plan.At-1, 0)]
	}
	pg := b.page(s, t, "Canary")
	pg.Content = content
	render(w, http.StatusOK, canaryPage, pg)
}

// arm reads one arm of a canary form: fields prefix_runner, prefix_access,
// prefix_error, prefix_sshd; nil when all are empty.
func arm(f map[string][]string, prefix, format string) *CanaryArm {
	get := func(k string) string {
		if v := f[prefix+"_"+k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	a := CanaryArm{Runner: get("runner"), Access: get("access"), Error: get("error"), SSHD: get("sshd")}
	if a.Runner == "" && a.Access == "" && a.Error == "" && a.SSHD == "" {
		return nil
	}
	if a.Access != "" {
		a.Format = format
	}
	return &a
}

func (b *Board) refuse(w http.ResponseWriter, s session, t, title string, err error) {
	pg := b.page(s, t, title)
	pg.Content = err.Error()
	code := http.StatusBadRequest
	if errors.Is(err, store.ErrNotFound) {
		code = http.StatusNotFound
	}
	render(w, code, errorPage, pg)
}

func (b *Board) startCanary(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	format := strings.TrimSpace(f.Get("format"))
	if format == "" {
		format = TapFormat
	}
	spec := DefaultCanary()
	first := CanaryStep{Name: strings.TrimSpace(f.Get("step")), Control: arm(f, "control", format)}
	if a := arm(f, "canary", format); a != nil {
		first.Canary = *a
	}
	if bucket := strings.TrimSpace(f.Get("alb_bucket")); bucket != "" {
		cp, err1 := strconv.Atoi(strings.TrimSpace(f.Get("alb_canary_port")))
		bp, err2 := strconv.Atoi(strings.TrimSpace(f.Get("alb_control_port")))
		if err1 != nil || err2 != nil || cp == bp {
			b.refuse(w, s, t, "Canary not started", errors.New("give the canary's and the control's listener ports, which must differ"))
			return
		}
		logs := ALBLogs{Connection: f.Get("alb_connection"), Region: strings.TrimSpace(f.Get("alb_region")), Bucket: bucket, Prefix: strings.TrimSpace(f.Get("alb_prefix"))}
		ca, ba := logs, logs
		ca.Port, ba.Port = cp, bp
		first.Canary, first.Control = CanaryArm{ALB: &ca}, &CanaryArm{ALB: &ba}
	}
	spec.Steps = append(spec.Steps, first)
	for _, n := range strings.Split(f.Get("later"), "\n") {
		if n = strings.TrimSpace(n); n != "" && len(spec.Steps) < 20 {
			spec.Steps = append(spec.Steps, CanaryStep{Name: n})
		}
	}
	id, err := b.P.StartCanary(r.Context(), t, r.PathValue("id"), spec, s.Login)
	if err != nil {
		b.refuse(w, s, t, "Canary not started", err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/canary/"+id, http.StatusSeeOther)
}

func (b *Board) nextStep(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	format := strings.TrimSpace(f.Get("format"))
	if format == "" {
		format = TapFormat
	}
	st := CanaryStep{Name: strings.TrimSpace(f.Get("step")), Control: arm(f, "control", format)}
	if a := arm(f, "canary", format); a != nil {
		st.Canary = *a
	}
	if err := b.P.NextStep(r.Context(), t, r.PathValue("id"), st); err != nil {
		b.refuse(w, s, t, "Step not started", err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/canary/"+r.PathValue("id"), http.StatusSeeOther)
}

func (b *Board) stopCanary(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.StopCanary(r.Context(), t, r.PathValue("id"), s.Login); err != nil {
		b.refuse(w, s, t, "Not stopped", err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/canary/"+r.PathValue("id"), http.StatusSeeOther)
}

// judge records whether a decision was right or unnecessary: M6 counts
// the unnecessary rollbacks.
func (b *Board) judge(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	v := r.PostForm.Get("judged")
	if v != "right" && v != "unnecessary" {
		b.refuse(w, s, t, "Not recorded", errors.New("a decision is judged right or unnecessary"))
		return
	}
	if err := b.P.DB.JudgeDecision(r.Context(), t, r.PathValue("id"), v, s.Login); err != nil {
		b.refuse(w, s, t, "Not recorded", err)
		return
	}
	back := r.PostForm.Get("canary")
	if _, err := b.P.DB.CanaryByID(r.Context(), t, back); err != nil {
		http.Redirect(w, r, "/t/"+t+"/rollouts", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/canary/"+back, http.StatusSeeOther)
}

func (b *Board) rotationDetail(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	rot, pl, err := b.P.loadRotation(ctx, t, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	content := map[string]any{"R": rot, "P": pl, "Now": b.now()}
	if rot.Kind == "ssh-host-key" {
		cs, _ := b.P.DB.RotationClients(ctx, t, rot.ID)
		content["Clients"] = cs
	}
	if pl.Schedule != nil {
		content["RemoveAt"] = pl.RemoveAt()
		content["SwitchOK"] = !b.now().Before(pl.Schedule.Switch)
	}
	if pl.PR != 0 {
		content["PRURL"] = fmt.Sprintf("%s/%s/pull/%d", strings.TrimSuffix(b.OAuth.WebBase, "/"), pl.Repo, pl.PR)
	}
	pg := b.page(s, t, "Rotation")
	pg.Content = content
	render(w, http.StatusOK, rotationPage, pg)
}

func duration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		return time.Duration(n * 24 * float64(time.Hour)), err
	}
	return time.ParseDuration(s)
}

func (b *Board) startHostKey(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	spec := HostKeySpec{Config: strings.TrimSpace(f.Get("config")), OldKey: strings.TrimSpace(f.Get("old_key")), NewKey: strings.TrimSpace(f.Get("new_key")),
		NewType: f.Get("new_type"), Runner: strings.TrimSpace(f.Get("runner")), Log: strings.TrimSpace(f.Get("log"))}
	switch spec.NewType {
	case "ssh-ed25519", "ecdsa-sha2-nistp384", "ssh-mldsa44-ed25519":
	default:
		spec.NewType = "ssh-ed25519"
	}
	id, err := b.P.StartHostKeyRotation(r.Context(), t, strings.TrimSpace(f.Get("repo")), spec, s.Login)
	if err != nil {
		b.refuse(w, s, t, "Rotation not started", err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/rotation/"+id, http.StatusSeeOther)
}

func (b *Board) startToken(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	spec := TokenKeySpec{File: strings.TrimSpace(f.Get("file")), OldKid: strings.TrimSpace(f.Get("old_kid")),
		New: tokenkey.JWK{Kid: strings.TrimSpace(f.Get("new_kid"))}, SignerFile: strings.TrimSpace(f.Get("signer_file"))}
	var errs []string
	for _, d := range []struct {
		field string
		into  *time.Duration
	}{{"c", &spec.CacheMax}, {"w", &spec.Switch}, {"l", &spec.TokenLife}, {"s", &spec.Skew}} {
		v, err := duration(f.Get(d.field))
		if err != nil {
			errs = append(errs, strings.ToUpper(d.field)+" is not a duration (write 6h, 90m or 1d)")
		}
		*d.into = v
	}
	if len(errs) > 0 {
		b.refuse(w, s, t, "Rotation not started", errors.New(strings.Join(errs, "; ")))
		return
	}
	id, err := b.P.StartTokenKeyRotation(r.Context(), t, strings.TrimSpace(f.Get("repo")), spec, f.Get("public_key"), s.Login)
	if err != nil {
		b.refuse(w, s, t, "Rotation not started", err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/rotation/"+id, http.StatusSeeOther)
}

func (b *Board) rotationAction(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	var err error
	switch r.PathValue("action") {
	case "confirm":
		err = b.P.ConfirmRotation(ctx, t, id, s.Login)
	case "switch":
		err = b.P.SwitchSigners(ctx, t, id)
	case "force":
		err = b.P.ForceRemoval(ctx, t, id, s.Login)
	case "stop":
		err = b.P.StopRotation(ctx, t, id, s.Login)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		b.refuse(w, s, t, "Refused", err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/rotation/"+id, http.StatusSeeOther)
}

func (b *Board) checkDeployKeys(w http.ResponseWriter, r *http.Request) {
	_, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.CheckDeployKeys(r.Context(), t); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/rollouts?done=inventory", http.StatusSeeOther)
}

func (b *Board) replaceDeployKey(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	repo, err1 := strconv.ParseInt(r.PathValue("repo"), 10, 64)
	key, err2 := strconv.ParseInt(r.PathValue("key"), 10, 64)
	if err1 != nil || err2 != nil {
		http.NotFound(w, r)
		return
	}
	id, err := b.P.ReplaceDeployKey(r.Context(), t, repo, key, r.PostForm.Get("public_key"), s.Login)
	if err != nil {
		b.refuse(w, s, t, "Replacement not started", err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/rotation/"+id, http.StatusSeeOther)
}

// cbom serves the tenant's cryptography bill of materials.
func (b *Board) cbom(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	name := b.page(s, t, "").Name
	bom, err := b.P.CBOM(r.Context(), t, name)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; version=1.6")
	w.Header().Set("Content-Disposition", `attachment; filename="cbom-`+strings.ReplaceAll(name, " ", "-")+`.json"`)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(bom)
}

var rolloutsPage = pageTemplate(`{{with .Content}}<h1>Rollouts</h1>
<p class="muted">A canary watches a change while your deployment widens it, from the logs a runner reads, and recommends promote,
roll back, or wait: it never moves traffic. A rotation replaces a key in stages, each with its own condition to go on.</p>

<h2>Canaries</h2>
{{if .Canaries}}<table><tr><th>Change</th><th>State</th><th>Step</th><th>Started</th></tr>
{{range .Canaries}}<tr><td><a href="canary/{{.ID}}">{{.Subject}}</a>{{with .FindingID}} <a class="small" href="f/{{.}}">finding</a>{{end}}</td>
<td><span class="b {{badge .State}}">{{.State}}</span>{{with .Note}}<div class="small muted">{{.}}</div>{{end}}</td>
<td class="small">{{.Step}} of {{.Steps}}: {{.StepName}}</td><td class="small">{{.CreatedAt.UTC.Format "2 Jan 15:04"}} by {{.CreatedBy}}</td></tr>{{end}}</table>
{{else}}<div class="card muted">No canary yet. Start one from a key-exchange change's page once its pull request is open.</div>{{end}}

<h2>Key rotations</h2>
{{if .Rotations}}<table><tr><th>Rotation</th><th>Stage</th><th>State</th><th>Started</th></tr>
{{range .Rotations}}<tr><td><a href="rotation/{{.ID}}">{{.Subject}}</a><div class="small muted">{{.Kind}}</div></td><td>{{.Stage}} of 3</td>
<td><span class="b {{badge .State}}">{{.State}}</span></td><td class="small">{{.CreatedAt.UTC.Format "2 Jan 15:04"}} by {{.CreatedBy}}</td></tr>{{end}}</table>
{{else}}<div class="card muted">No rotation yet.</div>{{end}}

<h2>Deploy keys</h2>
{{if .Keys}}<table><tr><th>Repository</th><th>Key</th><th>Status</th><th>Replace with (public key)</th></tr>
{{range .Keys}}<tr><td>{{.Repo}}</td><td><b>{{.Title}}</b><div class="small muted">{{.KeyType}} {{.Bits}} bits, {{if .ReadOnly}}read-only{{else}}can write{{end}}</div></td>
<td><span class="b {{badge .Status}}">{{.Status}}</span><div class="small muted">{{.Reason}}</div></td>
<td>{{if ne .Status "keep"}}<form method="post" action="deploykeys/{{.RepoID}}/{{.KeyID}}/replace"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="text" name="public_key" placeholder="ssh-ed25519 AAAA… ci@build" required style="min-width:16rem"> <button class="quiet">Replace</button></form>{{end}}</td></tr>{{end}}</table>
{{end}}<div class="card"><form method="post" action="deploykeys/check"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="quiet">List deploy keys</button></form>
<p class="muted small">Listing deploy keys needs the App's optional administration permission at read level, and replacing one needs it at
write level; only the deploy-key jobs ask for it. A replacement adds the new key with the old key's access, waits for you to confirm that
the pipeline ran with it, and only then deletes the old key. Generate the new key where the pipeline keeps its secrets: we receive only the
public half. Keys the App added stay if you uninstall it.</p></div>

<h2>Rotate an SSH host key</h2>
<div class="card"><form method="post" action="rotations/hostkey"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="hk-repo">Repository</label><select id="hk-repo" name="repo">{{range .Repos}}<option>{{.FullName}}</option>{{end}}</select>
<label for="hk-config">sshd_config in the repository</label><input type="text" id="hk-config" name="config" placeholder="ssh/sshd_config" required>
<label for="hk-old">HostKey to retire</label><input type="text" id="hk-old" name="old_key" placeholder="/etc/ssh/ssh_host_ecdsa_key" required>
<label for="hk-new">HostKey to add</label><input type="text" id="hk-new" name="new_key" placeholder="/etc/ssh/ssh_host_ed25519_key" required>
<label for="hk-type">New key type</label><select id="hk-type" name="new_type"><option value="ssh-ed25519">Ed25519</option>
<option value="ssh-mldsa44-ed25519">ML-DSA-44 + Ed25519 (server and clients on OpenSSH 10.6 or later)</option><option value="ecdsa-sha2-nistp384">ECDSA P-384 (policy requires NIST curves)</option></select>
<label for="hk-runner">Runner that reads sshd's log</label><select id="hk-runner" name="runner">{{range .Runners}}<option>{{.}}</option>{{else}}<option value="">enrol a runner first</option>{{end}}</select>
<label for="hk-log">sshd's log on that host</label><input type="text" id="hk-log" name="log" placeholder="/var/log/auth.log" required>
<p><button>Start</button></p><p class="muted small">Stage 1 offers both keys; clients learn the new one over a session the old key
authenticates. Stage 3 removes the old key once every client seen in the last 90 days has connected since stage 1. Only client
identities (user and key fingerprint) leave the runner, never log lines. For fleets of more than about 20 hosts, consider host
certificates first: rotation then needs no wait.</p></form></div>

<h2>Rotate a token-signing key</h2>
<div class="card"><form method="post" action="rotations/token"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="tk-repo">Repository</label><select id="tk-repo" name="repo">{{range .Repos}}<option>{{.FullName}}</option>{{end}}</select>
<label for="tk-file">Key set (JWKS) in the repository</label><input type="text" id="tk-file" name="file" placeholder="auth/jwks.json" required>
<label for="tk-old">Old key's kid</label><input type="text" id="tk-old" name="old_kid" required>
<label for="tk-kid">New key's kid</label><input type="text" id="tk-kid" name="new_kid" required>
<label for="tk-pub">New public key (PEM)</label><textarea id="tk-pub" name="public_key" rows="5" cols="66" placeholder="-----BEGIN PUBLIC KEY-----" required></textarea>
<label>C, W, L, S</label><input type="text" name="c" value="6h" aria-label="C" style="min-width:0;width:6rem"> <input type="text" name="w" value="2h" aria-label="W" style="min-width:0;width:6rem">
<input type="text" name="l" value="12h" aria-label="L" style="min-width:0;width:6rem"> <input type="text" name="s" value="5m" aria-label="S" style="min-width:0;width:6rem">
<label for="tk-signer">File naming the signing kid (optional)</label><input type="text" id="tk-signer" name="signer_file" placeholder="auth/signer.yaml">
<p><button>Start</button></p><p class="muted small">C is the longest any verifier caches the key set, W how long the signers take to switch,
L the longest token lifetime and S the clock skew verifiers allow. Signers switch at t1 = t0 + C and the old key goes at
t1 + W + L + S; then no valid token is rejected. The platform refuses either step earlier. The private key stays in your key store.</p></form></div>

<p class="small">Cryptography bill of materials (CycloneDX 1.6): <a href="cbom.json">cbom.json</a></p>{{end}}`)

var canaryPage = pageTemplate(`{{with .Content}}<p><a href="/t/{{$.Tenant}}/rollouts">← Rollouts</a></p>
<h1>Canary <span class="b {{badge .C.State}}">{{.C.State}}</span></h1>
{{with .C.Note}}<div class="card err">{{.}}</div>{{end}}
<div class="card"><dl>{{with .FindingID}}<dt>Change</dt><dd><a href="/t/{{$.Tenant}}/f/{{.}}">the finding and its pull request</a></dd>{{end}}
<dt>Controller</dt><dd>roll back when canary failures exceed {{printf "%.1f" .Spec.Config.RelRisk}} times control's (α {{.Spec.Config.Alpha}}, β {{.Spec.Config.Beta}}),
windows of {{.Spec.Window}}, at most {{.Spec.Config.MaxWindows}} windows a step</dd>
{{if .Plan.Baseline}}<dt>Soak baseline</dt><dd>{{printf "%.3f" .Plan.Baseline}} failure rate (from the control arm)</dd>{{end}}
{{if .Plan.Missed}}<dt>Missed windows</dt><dd>{{.Plan.Missed}} (the runner did not answer in time)</dd>{{end}}
<dt>Started</dt><dd>{{.C.CreatedAt.UTC.Format "2 Jan 2006 15:04"}} UTC by {{.C.CreatedBy}}</dd></dl></div>

<h2>Steps</h2><table><tr><th>#</th><th>Step</th><th>Canary arm</th><th>Control arm</th><th>Windows</th></tr>
{{range $i, $s := .Spec.Steps}}<tr><td>{{$i}}</td><td>{{$s.Name}}{{if eq $i $.Content.Plan.At}} <span class="b plain">current</span>{{end}}</td>
<td class="small">{{template "arm" $s.Canary}}</td>
<td class="small">{{with $s.Control}}{{template "arm" .}}{{else}}<span class="muted">none: soak</span>{{end}}</td>
<td>{{index $.Content.Windows $i}}</td></tr>{{end}}</table>

<h2>Decisions</h2>
{{range .Decisions}}<div class="card"><p><span class="b {{badge .Action}}">{{.Action}}</span> <b>{{.StepName}}</b> after {{.Windows}} windows,
{{.DecidedAt.UTC.Format "2 Jan 15:04"}} UTC. {{sentence .Reason}}.</p>
<table><tr><th>Class</th><th>Canary handshakes</th><th>Canary failures</th><th>Control handshakes</th><th>Control failures</th></tr>
{{range .Classes}}<tr><td>{{.Class}}</td><td>{{.Canary.Handshakes}}</td><td>{{.Canary.Failures}}</td><td>{{.Contrl.Handshakes}}</td><td>{{.Contrl.Failures}}</td></tr>{{end}}</table>
<p class="small">Log-likelihood ratio {{printf "%.2f" .LLR}}.
{{if .Judged}}Judged <b>{{.Judged}}</b> by {{.JudgedBy}}.{{else}}Was this decision right?
<form class="inline" method="post" action="/t/{{$.Tenant}}/decision/{{.ID}}/judge"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="canary" value="{{$.Content.C.ID}}">
<button class="quiet" name="judged" value="right">Right</button> <button class="quiet" name="judged" value="unnecessary">Unnecessary</button></form>{{end}}</p></div>
{{else}}<div class="card muted">No decision yet. Each window compares the arms' handshake failures; a decision comes when the evidence is strong enough either way.</div>{{end}}

{{with .Next}}<h2>Deploy the next step: {{.Name}}</h2>
<div class="card"><form method="post" action="/t/{{$.Tenant}}/canary/{{$.Content.C.ID}}/next"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<p>Widen the change to <b>{{.Name}}</b> in your deployment, then say where the hosts that now have it log. Give a control arm if some
hosts still do not have the change; without one, a soak against the control's failure rate decides.</p>
<input type="hidden" name="step" value="{{.Name}}"><input type="hidden" name="format" value="{{$.Content.Format}}">
<label>Canary arm: runner, access log, error log</label><input type="text" name="canary_runner" value="{{$.Content.Prev.Canary.Runner}}" style="min-width:10rem">
<input type="text" name="canary_access" placeholder="/var/log/nginx/access.log"> <input type="text" name="canary_error" placeholder="/var/log/nginx/error.log">
<label>Control arm (optional): runner, access log, error log</label><input type="text" name="control_runner" style="min-width:10rem">
<input type="text" name="control_access"> <input type="text" name="control_error">
<p><button>The step is deployed</button></p></form></div>{{end}}
{{if .Active}}<form method="post" action="/t/{{$.Tenant}}/canary/{{.C.ID}}/stop"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="danger">Stop watching</button></form>{{end}}
{{with .Plan.Log}}<h2>History</h2><ul class="small">{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}{{end}}{{end}}
{{define "arm"}}{{with .ALB}}connection logs <code>s3://{{.Bucket}}/{{.Prefix}}</code>, listener {{.Port}}{{else}}{{with .Runner}}<code>{{.}}</code>: {{end}}{{with .Access}}<code>{{.}}</code> {{end}}{{with .Error}}<code>{{.}}</code> {{end}}{{with .SSHD}}<code>{{.}}</code>{{end}}{{end}}`)

var rotationPage = pageTemplate(`{{with .Content}}<p><a href="/t/{{$.Tenant}}/rollouts">← Rollouts</a></p>
<h1>{{.R.Subject}}</h1>
<div class="card"><dl><dt>Kind</dt><dd>{{.R.Kind}}</dd><dt>Stage</dt><dd>{{.R.Stage}} of 3 · <span class="b {{badge .R.State}}">{{.R.State}}</span></dd>
{{with .PRURL}}<dt>Pull request</dt><dd><a href="{{.}}">#{{$.Content.P.PR}}</a>{{if $.Content.P.Merged}} merged{{end}}</dd>{{end}}
{{with .P.Note}}<dt>Note</dt><dd>{{.}}</dd>{{end}}
{{with .P.HostKey}}<dt>Configuration</dt><dd><code>{{.Config}}</code>: <code>{{.OldKey}}</code> → <code>{{.NewKey}}</code> ({{.NewType}})</dd>
<dt>Log</dt><dd><code>{{.Runner}}</code> reads <code>{{.Log}}</code>{{with $.Content.P.Read}}, last at {{.UTC.Format "2 Jan 15:04"}} UTC{{end}}</dd>{{end}}
{{with .P.Stage1}}<dt>Both keys offered</dt><dd>{{.UTC.Format "2 Jan 2006 15:04"}} UTC</dd>{{end}}
{{with .P.Token}}<dt>Key set</dt><dd><code>{{.File}}</code>: <code>{{.OldKid}}</code> → <code>{{.New.Kid}}</code> ({{.New.Kty}} {{.New.Alg}})</dd>
<dt>C, W, L, S</dt><dd>{{.CacheMax}}, {{.Switch}}, {{.TokenLife}}, {{.Skew}}</dd>{{end}}
{{with .P.Schedule}}<dt>t0, published</dt><dd>{{.Publish.UTC.Format "2 Jan 2006 15:04"}} UTC</dd><dt>t1, switch from</dt><dd>{{.Switch.UTC.Format "2 Jan 2006 15:04"}} UTC</dd>
<dt>t2, remove from</dt><dd>{{$.Content.RemoveAt.UTC.Format "2 Jan 2006 15:04"}} UTC{{with $.Content.P.Switched}} (signers switched {{.UTC.Format "2 Jan 15:04"}}){{end}}</dd>{{end}}
{{with .P.Deploy}}<dt>Old key</dt><dd>{{.OldTitle}} (id {{.OldID}}, {{if .ReadOnly}}read-only{{else}}can write{{end}})</dd><dt>New key</dt><dd><code class="small">{{.NewPub}}</code></dd>{{end}}
{{with .P.Replacement}}<dt>Replacement</dt><dd>{{.Stage}}{{if .NewID}}, new key id {{.NewID}}{{end}}</dd>{{end}}</dl></div>

{{with .P.Readiness}}<h2>Readiness</h2><div class="card"><p>{{.Known}} known clients, {{.Updated}} seen since stage 1.
{{if .Ready}}<span class="ok">Every known client has the new key.</span>{{else}}Waiting for:{{end}}</p>
{{if .Remaining}}<ul>{{range .Remaining}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}</div>{{end}}
{{if .Clients}}<table><tr><th>Client</th><th>Last seen before stage 1</th><th>First seen since</th></tr>
{{range .Clients}}<tr><td><code>{{.ID}}</code></td><td class="small">{{with .LastBefore}}{{.UTC.Format "2 Jan 2006 15:04"}}{{end}}</td><td class="small">{{with .FirstAfter}}{{.UTC.Format "2 Jan 2006 15:04"}}{{end}}</td></tr>{{end}}</table>{{end}}

{{if and (ne .R.State "done") (ne .R.State "stopped")}}<h2>Next</h2><div class="card">
{{if and (eq .R.Kind "ssh-host-key") (eq .R.Stage 1)}}{{if .P.Merged}}<p>Reload sshd on the server so it offers both keys, then:</p>
<form method="post" action="{{.R.ID}}/confirm"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>The server offers both keys now</button></form>{{else}}<p>Create the new key on the server and merge the stage 1 pull request.</p>{{end}}{{end}}
{{if and (eq .R.Kind "ssh-host-key") (eq .R.Stage 2)}}<p>The removal opens by itself when every known client has connected. To remove it now, the clients above that have not connected will fail:</p>
<form method="post" action="{{.R.ID}}/force"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="danger">Open the removal now</button></form>{{end}}
{{if and (eq .R.Kind "token-key") (eq .R.Stage 1)}}{{if .P.Merged}}<p>Deploy the key set so verifiers can fetch it, then:</p>
<form method="post" action="{{.R.ID}}/confirm"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>The new key is published</button></form>{{else}}<p>Merge the stage 1 pull request.</p>{{end}}{{end}}
{{if and (eq .R.Kind "token-key") (eq .R.Stage 2)}}{{if .SwitchOK}}<p>t1 has passed: signers may switch to the new key.</p>
{{if .P.Token.SignerFile}}<form class="inline" method="post" action="{{.R.ID}}/switch"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="quiet">Open the signer switch</button></form>{{end}}
<form class="inline" method="post" action="{{.R.ID}}/confirm"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Every signer has switched</button></form>
{{else}}<p>Signers may not switch before t1: a verifier may still hold a key set without the new key.</p>{{end}}{{end}}
{{if and (eq .R.Kind "token-key") (eq .R.Stage 3)}}<p>The removal opens by itself at t2. Until then, switching the signers back is safe: both keys are published.</p>{{end}}
{{if and (eq .R.Kind "deploy-key") (eq .R.Stage 1)}}<p>Store the new private key where the pipeline reads it and run the pipeline once. Then:</p>
<form method="post" action="{{.R.ID}}/confirm"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>The pipeline ran with the new key</button></form>{{end}}
<p><form class="inline" method="post" action="{{.R.ID}}/stop"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="danger">Stop the rotation</button></form></p></div>{{end}}

<h2>History</h2><ul class="small">{{range .R.Log}}<li>{{.At.UTC.Format "2 Jan 2006 15:04"}} UTC{{with .By}} ({{.}}){{end}}: {{.Text}}</li>{{end}}</ul>{{end}}`)
