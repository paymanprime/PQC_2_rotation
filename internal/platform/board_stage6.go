package platform

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/datakeys"
	"github.com/paymanprime/rotation_pqc/internal/scim"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

func (b *Board) stage6Routes(mux *http.ServeMux) {
	// SCIM provisioning (S6.5): its own bearer tokens, no session.
	mux.Handle("/scim/v2/", &scim.Handler{Backend: store.SCIMBackend{DB: b.P.DB, Now: b.Now}})
	mux.HandleFunc("POST /t/{tenant}/access/scim", b.enableSCIM)
	mux.HandleFunc("POST /t/{tenant}/access/scim/revoke", b.revokeSCIM)
	// The audit log, its API and exports (S6.6); customer-managed keys (S6.7).
	mux.HandleFunc("GET /t/{tenant}/audit", b.auditPage)
	mux.HandleFunc("POST /t/{tenant}/audit/export", b.setAuditExport)
	mux.HandleFunc("POST /t/{tenant}/audit/export/now", b.exportAuditNow)
	mux.HandleFunc("POST /t/{tenant}/audit/tokens", b.createAPIToken)
	mux.HandleFunc("POST /t/{tenant}/audit/tokens/{id}/revoke", b.revokeAPIToken)
	mux.HandleFunc("POST /t/{tenant}/audit/key", b.setCMK)
	mux.HandleFunc("GET /api/v1/audit/events", b.auditAPI)
	// Data-encryption keys (S6.2, S6.3).
	mux.HandleFunc("GET /t/{tenant}/data", b.dataPage)
	mux.HandleFunc("POST /t/{tenant}/data/{id}/sops", b.proposeSOPS)
}

// keyAlert is the banner for a tenant whose own key the product cannot use.
func (b *Board) keyAlert(ctx context.Context, t string) template.HTML {
	if c, err := b.P.DB.CMK(ctx, t); err == nil && c.State == "unavailable" {
		return template.HTML(`<b>Your encryption key is unavailable</b> (` + template.HTMLEscapeString(c.KeyARN) + `). Since ` +
			c.ChangedAt.UTC().Format("2 Jan 2006 15:04") + ` UTC the product cannot read or write this organisation's repository snapshots, ` +
			`so no new changes are prepared. Re-enable the key or restore its policy and access returns within minutes; nothing is lost. ` +
			`<a href="/t/` + template.HTMLEscapeString(t) + `/audit">Details</a>.`)
	}
	return ""
}

// --- SCIM -------------------------------------------------------------------

var scimTokenPage = pageTemplate(`{{with .Content}}<p><a href="/t/{{$.Tenant}}/access">← Access</a></p><h1>SCIM token</h1>
<div class="card"><p>Give your identity provider this endpoint and token. The token is not shown again; only its hash is kept.</p>
<dl><dt>Endpoint (tenant URL)</dt><dd><code>{{.Endpoint}}</code></dd><dt>Token</dt><dd><pre>{{.Token}}</pre></dd>
<dt>Members group</dt><dd>{{.Group}}</dd></dl></div>
<h2>Okta</h2><p class="small">Applications → your Rotation Autopilot app → Provisioning → Integration: SCIM connector base URL is the
endpoint, unique identifier field <code>userName</code>, authentication mode HTTP Header with the token. Enable Create, Update and
Deactivate Users, and push the group <b>{{.Group}}</b>.</p>
<h2>Microsoft Entra ID</h2><p class="small">Enterprise application → Provisioning → Automatic: tenant URL is the endpoint, secret token
is the token. Entra sends Boolean values as strings unless the <code>aadOptscim062020</code> flag is set; both forms are accepted.</p>{{end}}`)

func (b *Board) enableSCIM(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if _, err := b.P.DB.SSO(ctx, t); err != nil {
		b.say(w, s, t, "Connect an identity provider for single sign-on first: SCIM decides who may sign in through it.")
		return
	}
	group := strings.TrimSpace(r.PostForm.Get("member_group"))
	if group == "" {
		group = "Autopilot members"
	}
	if len(group) > 200 {
		b.say(w, s, t, "The group name is too long.")
		return
	}
	tok, err := b.P.DB.EnableSCIM(ctx, t, group, s.Login, b.now())
	if err != nil {
		b.fail(w, s, t, err)
		return
	}
	pg := b.page(s, t, "SCIM token")
	pg.Content = map[string]any{"Endpoint": b.BaseURL + "/scim/v2", "Token": tok, "Group": group}
	render(w, http.StatusOK, scimTokenPage, pg)
}

func (b *Board) revokeSCIM(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.DB.RevokeSCIMTokens(r.Context(), t, s.Login, b.now()); err != nil {
		b.fail(w, s, t, err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/access?done="+url.QueryEscape("SCIM tokens revoked. The directory stays as it is until a new token is issued."), http.StatusSeeOther)
}

// --- Audit log --------------------------------------------------------------

// AuditPageSize is the most events one API page returns.
const AuditPageSize = 1000

// auditRow is one event as the board shows it.
type auditRow struct {
	Seq                   int
	At                    time.Time
	Action, Actor, Target string
	IP                    string
	Details               string
}

func auditRows(es []store.AuditEvent) []auditRow {
	var out []auditRow
	for i := len(es) - 1; i >= 0; i-- {
		e := es[i]
		var rec struct {
			Body struct {
				Actor   struct{ Kind, ID string }
				Target  string
				IP      string
				Details map[string]any
			}
		}
		json.Unmarshal(e.Line, &rec)
		var det []string
		for k, v := range rec.Body.Details {
			det = append(det, fmt.Sprintf("%s: %v", k, v))
		}
		slices.Sort(det)
		out = append(out, auditRow{Seq: e.Seq, At: e.At, Action: e.Action, Actor: rec.Body.Actor.Kind + " " + rec.Body.Actor.ID,
			Target: rec.Body.Target, IP: rec.Body.IP, Details: strings.Join(det, " · ")})
	}
	return out
}

var auditPage = pageTemplate(`{{with .Content}}<h1>Audit log</h1>
<p class="muted">Every sign-in, access change, connection, setting and change this organisation's account sees, in order. Each record
carries the hash of the one before; the database refuses a record that leaves a gap or breaks the link, and the service cannot edit or
delete records. The log's head is signed each day with the evidence heads, with P-384 and ML-DSA-65.</p>
<div class="stats"><div class="stat"><b>{{.Head}}</b><span>events</span></div>
<div class="stat"><b><code class="small">{{.HeadHash}}</code></b><span>head hash</span></div>
<div class="stat"><b>{{.Exported}}</b><span>exported to your bucket</span></div></div>
{{if .Rows}}<table><tr><th>#</th><th>When (UTC)</th><th style="width:17rem">Who</th><th>What</th></tr>
{{range .Rows}}<tr><td class="num">{{.Seq}}</td><td class="num small">{{.At.UTC.Format "2 Jan 15:04:05"}}</td><td class="small">{{.Actor}}{{with .IP}}<div class="muted">{{.}}</div>{{end}}</td>
<td><span class="b plain">{{.Action}}</span> {{.Target}}{{with .Details}}<div class="muted small">{{.}}</div>{{end}}</td></tr>{{end}}</table>
<p class="muted small">The latest {{len .Rows}}. Read the rest through the API.</p>{{else}}<p class="muted">No events yet.</p>{{end}}

<h2>API</h2>
<p class="small">Read the log with a token: <code>GET {{.API}}?cursor=v1.0&amp;limit=1000</code> with
<code>Authorization: Bearer apt_…</code>. Each page returns up to 1,000 events as canonical JSON lines and a <code>next_cursor</code>,
a position in the chain: events appended while you page are read once, at the end. A token is tied to the person who made it and is
revoked when your directory deactivates them.</p>
{{if .Tokens}}<table><tr><th>Name</th><th>Made</th><th>Last used</th><th></th></tr>
{{range .Tokens}}<tr><td>{{.Name}} <span class="muted small">{{.Scope}}</span></td><td class="small">{{.CreatedAt.UTC.Format "2 Jan 2006"}} by {{.CreatedBy}}</td>
<td class="small">{{with .RevokedAt}}<span class="b plain">revoked {{.UTC.Format "2 Jan 2006"}}</span>{{else}}{{with .LastUsed}}{{.UTC.Format "2 Jan 2006 15:04"}}{{else}}never{{end}}{{end}}</td>
<td>{{if not .RevokedAt}}<form class="inline" method="post" action="audit/tokens/{{.ID}}/revoke"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="danger">Revoke</button></form>{{end}}</td></tr>{{end}}</table>{{end}}
<div class="card"><form method="post" action="audit/tokens"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="tn">New read-only token, named for where it will be used</label><input type="text" id="tn" name="name" placeholder="SIEM collector" required>
<p><button>Make a token</button></p></form></div>

<h2>Encrypted exports to your bucket</h2>
{{with .Recipient}}<div class="card"><dl><dt>Bucket</dt><dd><code>s3://{{.Bucket}}/autopilot-audit/{{$.Tenant}}/</code> in {{.Region}}, owned by account {{.AccountID}}</dd>
<dt>Public key</dt><dd><code>{{$.Content.KeySum}}</code> <span class="muted small">(SHA-256 of the ML-KEM-768 + X25519 key)</span></dd>
<dt>Set</dt><dd class="small">{{.AddedAt.UTC.Format "2 Jan 2006 15:04"}} UTC by {{.AddedBy}}</dd></dl>
<form method="post" action="audit/export/now"><input type="hidden" name="csrf" value="{{$.CSRF}}"><p><button class="quiet">Export new events now</button></p></form></div>{{end}}
{{if .Exports}}<table><tr><th>Events</th><th>Object</th><th>Written</th></tr>
{{range .Exports}}<tr><td class="num">{{.From}}–{{.To}}</td><td class="small"><code>{{.ObjectKey}}.hpke</code> and <code>.json</code></td><td class="small">{{.CreatedAt.UTC.Format "2 Jan 2006 15:04"}}</td></tr>{{end}}</table>{{end}}
<div class="card"><form method="post" action="audit/export"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<p><b>{{if .Recipient}}Change where exports go{{else}}Export the log to your own bucket{{end}}</b></p>
<label for="eb">Bucket</label><input type="text" id="eb" name="bucket" placeholder="acme-security-logs" required>
<label for="er">Region</label><input type="text" id="er" name="region" placeholder="us-east-1" required>
<label for="ea">Account that owns it</label><input type="text" id="ea" name="account" placeholder="111122223333" required>
<label for="ek">Post-quantum public key: an age recipient (<code>age1pq1…</code>) or the base64 of a 1,216-byte MLKEM768-X25519 key</label>
<textarea id="ek" name="public_key" rows="3" cols="60" required></textarea>
<p><button>Save</button></p><p class="muted small">Each hour, new events are written as <code>autopilot-audit/{{$.Tenant}}/FROM-TO.hpke</code>,
encrypted to your key with HPKE (MLKEM768-X25519, HKDF-SHA256, AES-256-GCM), with a manifest beside it. Your bucket policy must let
the worker role <code>s3:PutObject</code> under that prefix; requests name your account as the bucket's owner, so nothing is written to a
bucket anyone else holds. Open a batch with <code>internal/auditlog/testdata/audit_decrypt.py</code>; it needs only the
<code>cryptography</code> library and your private seed, which never leaves you.</p></form></div>

<h2>Customer-managed key</h2>
<p class="small">Repository snapshots kept between a scan and its pull request can be encrypted under data keys that only your own AWS
KMS key unwraps. Every use appears in your CloudTrail with this organisation's ID in the encryption context, and you can stop the product's
access at any time by disabling the key or editing its policy: within five minutes, reads stop and nothing new is prepared.
Findings, the inventory and this log are not covered: they are what the board shows.</p>
{{with .CMK}}{{if .KeyARN}}<div class="card"><dl><dt>Key</dt><dd><code>{{.KeyARN}}</code></dd><dt>State</dt><dd><span class="b {{if eq .State "ok"}}done{{else}}bad{{end}}">{{.State}}</span></dd>
<dt>Changed</dt><dd class="small">{{.ChangedAt.UTC.Format "2 Jan 2006 15:04"}} UTC by {{.ChangedBy}}</dd></dl></div>{{end}}{{end}}
<div class="card"><form method="post" action="audit/key"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="ck">Key ARN (not an alias)</label><input type="text" id="ck" name="key_arn" placeholder="arn:aws:kms:us-east-1:111122223333:key/…" required>
<p><button>{{if .CMK.KeyARN}}Move to this key{{else}}Use this key{{end}}</button></p>
<p class="muted small">Add the statement in <code>deploy/customer/cmk-key-policy.json</code> to the key's policy first, with this
organisation's ID <code>{{$.Tenant}}</code> and the worker role <code>{{.WorkerRole}}</code>. Moving to a new key re-encrypts every kept object
under it; disable the old key only after that has run.</p></form></div>{{end}}`)

func (b *Board) auditPage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	head, hash, err := b.P.DB.AuditHead(ctx, t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	es, _, err := b.P.DB.AuditPage(ctx, t, max(head-50, 0), 50)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	content := map[string]any{"Head": head, "HeadHash": hex.EncodeToString(hash[:])[:16] + "…", "Rows": auditRows(es),
		"API": b.BaseURL + "/api/v1/audit/events", "WorkerRole": b.P.Scanner}
	if head == 0 {
		content["HeadHash"] = "—"
	}
	content["Tokens"], _ = b.P.DB.APITokens(ctx, t)
	if rc, err := b.P.DB.AuditRecipientFor(ctx, t); err == nil {
		sum := sha256.Sum256(rc.PublicKey)
		content["Recipient"], content["KeySum"] = rc, hex.EncodeToString(sum[:])
	}
	content["Exports"], _ = b.P.DB.AuditExports(ctx, t, 20)
	last, _ := b.P.DB.LastAuditExport(ctx, t)
	content["Exported"] = fmt.Sprintf("%d of %d", last, head)
	c, _ := b.P.DB.CMK(ctx, t)
	content["CMK"] = c
	pg := b.page(s, t, "Audit log")
	pg.Content = content
	pg.Flash = r.URL.Query().Get("done")
	pg.Alert = b.keyAlert(ctx, t)
	render(w, http.StatusOK, auditPage, pg)
}

var (
	bucketRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	kmsKeyRe  = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/(mrk-)?[0-9a-f-]{32,36}$`)
)

// ExportKey reads the customer's export key: an age post-quantum recipient,
// or the base64 of the raw MLKEM768-X25519 public key. Either way it must
// be a key the HPKE implementation accepts.
func ExportKey(s string) ([]byte, error) {
	s = strings.Join(strings.Fields(s), "")
	var k []byte
	if strings.HasPrefix(strings.ToLower(s), "age1pq1") {
		hrp, data, err := datakeys.Bech32Decode(s)
		if err != nil || hrp != "age1pq" {
			return nil, errors.New("that age recipient does not decode")
		}
		k = data
	} else {
		var err error
		if k, err = base64.StdEncoding.DecodeString(s); err != nil {
			if k, err = base64.RawURLEncoding.DecodeString(s); err != nil {
				return nil, errors.New("the key is neither an age1pq1 recipient nor base64")
			}
		}
	}
	if len(k) != 1216 {
		return nil, fmt.Errorf("the key is %d bytes; an MLKEM768-X25519 public key is 1,216", len(k))
	}
	if _, err := hpke.MLKEM768X25519().NewPublicKey(k); err != nil {
		return nil, errors.New("the key is not a valid MLKEM768-X25519 public key")
	}
	return k, nil
}

func (b *Board) setAuditExport(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.formN(w, r, 16<<10)
	if !ok {
		return
	}
	f := r.PostForm
	rc := store.AuditRecipient{Bucket: strings.TrimSpace(f.Get("bucket")), Region: strings.TrimSpace(f.Get("region")),
		AccountID: strings.TrimSpace(f.Get("account")), AddedBy: s.Login}
	switch {
	case !bucketRe.MatchString(rc.Bucket):
		b.say(w, s, t, "A bucket name is 3 to 63 lower-case letters, digits and hyphens (names with dots are not supported).")
		return
	case !regionName.MatchString(rc.Region):
		b.say(w, s, t, "That is not an AWS region name, such as us-east-1.")
		return
	case !accountRe.MatchString(rc.AccountID):
		b.say(w, s, t, "The account is the 12-digit ID of the AWS account that owns the bucket.")
		return
	}
	k, err := ExportKey(f.Get("public_key"))
	if err != nil {
		b.say(w, s, t, sentence(err.Error()))
		return
	}
	rc.PublicKey = k
	ctx := r.Context()
	if err := b.P.DB.SetAuditRecipient(ctx, t, rc, b.now()); err != nil {
		b.fail(w, s, t, err)
		return
	}
	b.P.StartAuditExports(ctx, t)
	http.Redirect(w, r, "/t/"+t+"/audit?done="+url.QueryEscape("Export settings saved. The history so far is being exported now, then new events every hour."), http.StatusSeeOther)
}

// StartAuditExports queues an export of everything not yet exported and
// the hourly chain (one per tenant: the chain's job keys are the hour).
func (p *Platform) StartAuditExports(ctx context.Context, tenant string) error {
	now := p.now()
	if _, err := p.DB.Enqueue(ctx, tenant, "audit.export", fmt.Sprintf("%s/now/%d", tenant, now.UnixNano()), auditExportPayload{}); err != nil {
		return err
	}
	next := now.Add(ExportEvery).Truncate(ExportEvery)
	_, err := p.DB.EnqueueAfter(ctx, tenant, "audit.export", fmt.Sprintf("%s/%d", tenant, next.Unix()), auditExportPayload{Chain: true}, next.Sub(now))
	return err
}

func (b *Board) exportAuditNow(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if _, err := b.P.DB.Enqueue(r.Context(), t, "audit.export", fmt.Sprintf("%s/now/%d", t, b.now().UnixNano()), auditExportPayload{}); err != nil {
		b.fail(w, s, t, err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/audit?done="+url.QueryEscape("An export of new events is queued."), http.StatusSeeOther)
}

var apiTokenPage = pageTemplate(`{{with .Content}}<p><a href="/t/{{$.Tenant}}/audit">← Audit log</a></p><h1>API token</h1>
<div class="card"><p><b>{{.Name}}</b>: reads this organisation's audit log. It is not shown again; only its hash is kept.</p><pre>{{.Token}}</pre></div>
<pre>curl -fsS -H "Authorization: Bearer {{.Token}}" '{{.API}}?cursor=v1.0&amp;limit=1000'</pre>{{end}}`)

func (b *Board) createAPIToken(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if name == "" || len(name) > 100 {
		b.say(w, s, t, "Name the token (up to 100 characters) for where it will be used.")
		return
	}
	_, tok, err := b.P.DB.CreateAPIToken(r.Context(), t, name, "audit:read", s.Login, b.now())
	if err != nil {
		b.fail(w, s, t, err)
		return
	}
	pg := b.page(s, t, "API token")
	pg.Content = map[string]any{"Name": name, "Token": tok, "API": b.BaseURL + "/api/v1/audit/events"}
	render(w, http.StatusOK, apiTokenPage, pg)
}

func (b *Board) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.DB.RevokeAPIToken(r.Context(), t, r.PathValue("id"), s.Login, b.now()); err != nil {
		b.fail(w, s, t, err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/audit", http.StatusSeeOther)
}

func (b *Board) setCMK(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	arn := strings.TrimSpace(r.PostForm.Get("key_arn"))
	if !kmsKeyRe.MatchString(arn) {
		b.say(w, s, t, "That is not a KMS key ARN. Use the key's ARN (arn:aws:kms:REGION:ACCOUNT:key/ID), not an alias: an alias can be pointed at another key without you seeing it here.")
		return
	}
	ctx := r.Context()
	if err := b.P.DB.SetCMK(ctx, t, arn, s.Login, b.now()); err != nil {
		b.fail(w, s, t, err)
		return
	}
	b.P.DB.Enqueue(ctx, t, "cmk.rewrap", fmt.Sprintf("%s/%d", t, b.now().UnixNano()), struct{}{})
	http.Redirect(w, r, "/t/"+t+"/audit?done="+url.QueryEscape("Key saved. The worker checks it and re-encrypts kept objects under it; its state shows here."), http.StatusSeeOther)
}

// auditAPI serves the log to a token with the audit:read scope. The
// cursor is v1.N: the sequence number of the last event read.
func (b *Board) auditAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(tok, "apt_") {
		w.Header().Set("WWW-Authenticate", `Bearer realm="audit"`)
		fail(http.StatusUnauthorized, "a bearer token is required")
		return
	}
	ctx := r.Context()
	t, _, err := b.P.DB.APITokenTenant(ctx, strings.TrimSpace(tok), "audit:read")
	if errors.Is(err, store.ErrNotFound) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="audit", error="invalid_token"`)
		fail(http.StatusUnauthorized, "the token is not valid")
		return
	}
	if err != nil {
		fail(http.StatusServiceUnavailable, "unavailable")
		return
	}
	q := r.URL.Query()
	after := 0
	if c := q.Get("cursor"); c != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(c, "v1."))
		if !strings.HasPrefix(c, "v1.") || err != nil || n < 0 || strconv.Itoa(n) != strings.TrimPrefix(c, "v1.") {
			fail(http.StatusBadRequest, "malformed cursor")
			return
		}
		after = n
	}
	limit := AuditPageSize
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > AuditPageSize {
			fail(http.StatusBadRequest, fmt.Sprintf("limit is 1 to %d", AuditPageSize))
			return
		}
		limit = n
	}
	es, head, err := b.P.DB.AuditPage(ctx, t, after, limit)
	if err != nil {
		fail(http.StatusServiceUnavailable, "unavailable")
		return
	}
	if after > head {
		fail(http.StatusBadRequest, "the cursor is beyond the end of the log")
		return
	}
	events := make([]json.RawMessage, 0, len(es))
	next := after
	for _, e := range es {
		events = append(events, e.Line)
		next = e.Seq
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"events": events, "next_cursor": "v1." + strconv.Itoa(next), "more": next < head, "head_seq": head})
}

// --- Data-encryption keys ---------------------------------------------------

type dataRow struct {
	store.Finding
	File, Subject, Repo, Web, Reason string
	Line                             int
	SOPS                             bool                 // step 2 can be proposed for it
	Change                           *store.ChangeSummary // the latest change for it
}

var dataPage = pageTemplate(`{{with .Content}}<h1>Data-encryption keys</h1>
<p class="muted">The asymmetric keys that protect data rather than connections: SOPS and age recipients, sealed secrets and KMS keys used
for encryption. Data encrypted to a classical key today can be stored now and decrypted once a quantum computer exists, so this is the
inventory to change first. The CI check fails a pull request that adds a classical recipient or weakens a post-quantum one.</p>
<div class="stats"><div class="stat"><b>{{.Counts.repository}}</b><span>in the repository: values must change</span></div>
<div class="stat"><b>{{.Counts.runtime}}</b><span>used at run time</span></div>
<div class="stat"><b>{{.Counts.blocked}}</b><span>blocked</span></div></div>
{{range .Groups}}{{if .Rows}}<h2>{{.Title}}</h2><p class="muted small">{{.Note}}</p>
<table><tr><th style="width:11rem">Where</th><th style="width:13rem">Key</th><th style="width:8rem">Now</th><th style="width:12rem">Target</th><th>Status</th></tr>
{{range .Rows}}{{$row := .}}<tr><td><a href="/t/{{$.Tenant}}/f/{{.ID}}"><code>{{.File}}{{if .Line}}:{{.Line}}{{end}}</code></a><div class="muted small">{{.Repo}}</div></td>
<td class="small">{{.Subject}}<div class="muted">{{.Rule}}</div></td><td class="small">{{.Current}}</td><td class="small">{{with .Target}}{{.}}{{else}}<span class="muted">fix the configuration first</span>{{end}}</td>
<td><span class="b {{badge .Status}}">{{.Status}}</span>{{with .Reason}}<div class="small">{{sentence .}}</div>{{end}}
{{with .Change}}<div class="small"><a href="/t/{{$.Tenant}}/f/{{$row.ID}}">change</a> <span class="b {{badge .Status}}">{{.Status}}</span>{{if .PR}} pull request #{{.PR}}{{end}}</div>{{end}}
{{if .SOPS}}<details class="small"><summary>Propose the post-quantum recipients (step 2)</summary>
<form method="post" action="/t/{{$.Tenant}}/data/{{.ID}}/sops"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="r-{{.ID}}">The <code>age1pq1…</code> recipients from step 1, one per line</label><textarea id="r-{{.ID}}" name="recipients" rows="3" cols="50" required></textarea>
<p><button class="quiet">Check and prepare the change</button></p></form></details>{{end}}</td></tr>{{end}}</table>{{end}}{{end}}
{{if not .Total}}<p class="muted">No data-encryption keys found in the connected repositories.</p>{{end}}
{{if .SOPS}}<h2>Moving SOPS to post-quantum recipients</h2>
<p class="small">Re-wrapping the data key for new recipients (<code>sops updatekeys</code>) is not enough: older versions of each file
in the repository's history unwrap the same data key. The order that removes the exposure:</p>
<table><tr><th>#</th><th>Who</th><th>Step</th><th>Done when</th></tr>
{{range $i, $s := .Plan}}<tr><td class="num">{{inc $i}}</td><td class="small">{{$s.Who}}</td><td class="small">{{$s.What}}</td><td class="small muted">{{$s.Gate}}</td></tr>{{end}}</table>
<p class="muted small">The product proposes step 2 as a pull request. Steps that decrypt run in your CI or on your runner: the
product never holds your decryption keys.</p>{{end}}
{{if .Counts.blocked}}<h2>Why some are blocked</h2><p class="small">A finding is blocked when there is no post-quantum replacement to
move to yet (sealed-secrets controllers and JOSE encryption have none standardised), or when the configuration is broken today (a
recipient that does not decode: sops refuses to encrypt to it). These stay on the list so the exposure is known; the reason is on each row.</p>{{end}}{{end}}`)

func (b *Board) dataPage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	fs, err := b.P.DB.OpenFindings(r.Context(), t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	changes, _ := b.P.DB.ChangeSummaries(r.Context(), t)
	counts := map[string]int{"repository": 0, "runtime": 0, "blocked": 0}
	var repo, runtime []dataRow
	sops := false
	for _, f := range fs {
		if f.Surface != "data" {
			continue
		}
		var loc struct {
			Repo, File, Subject, Web string
			Line                     int
		}
		var det struct{ Reason string }
		json.Unmarshal(f.Location, &loc)
		json.Unmarshal(f.Detail, &det)
		row := dataRow{Finding: f, File: loc.File, Line: loc.Line, Subject: loc.Subject, Repo: loc.Repo, Web: loc.Web, Reason: det.Reason,
			SOPS: SOPSRules[f.Rule] && f.Source == "repo"}
		if c, ok := changes[f.ID]; ok {
			row.Change = &c
			row.SOPS = row.SOPS && c.Status != "verified" && c.Status != "open"
		}
		if f.Status == "blocked" {
			counts["blocked"]++
		}
		if strings.HasPrefix(f.Rule, "data.sops.") || strings.HasPrefix(f.Rule, "data.age.") {
			sops = true
		}
		if f.Client == datakeys.ExposureRepository {
			counts["repository"]++
			repo = append(repo, row)
		} else {
			counts["runtime"]++
			runtime = append(runtime, row)
		}
	}
	for _, rows := range [][]dataRow{repo, runtime} {
		slices.SortFunc(rows, func(a, b dataRow) int {
			if c := strings.Compare(a.Repo+"\x00"+a.File, b.Repo+"\x00"+b.File); c != 0 {
				return c
			}
			return a.Line - b.Line
		})
	}
	type group struct {
		Title, Note string
		Rows        []dataRow
	}
	pg := b.page(s, t, "Data")
	pg.Alert = b.keyAlert(r.Context(), t)
	pg.Content = map[string]any{"Counts": counts, "Total": len(repo) + len(runtime), "SOPS": sops, "Plan": datakeys.SOPSPlan(),
		"Groups": []group{
			{"Committed ciphertexts", "Encrypted files and the rules that make them, in the repository. Every clone, fork and backup holds them, " +
				"so changing the keys is not enough: the values they protect must change too.", repo},
			{"Keys used at run time", "Keys that encrypt data the services produce. Where that data is stored decides the exposure; new data is protected once the key changes.", runtime},
		}}
	render(w, http.StatusOK, dataPage, pg)
}

func (b *Board) proposeSOPS(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.formN(w, r, 64<<10) // twenty recipients are about 40 KB
	if !ok {
		return
	}
	var rs []string
	for _, x := range strings.FieldsFunc(r.PostForm.Get("recipients"), func(c rune) bool { return c == '\n' || c == '\r' || c == ',' || c == ' ' }) {
		if x = strings.TrimSpace(x); x != "" && !slices.Contains(rs, x) {
			rs = append(rs, x)
		}
	}
	if err := b.P.RequestSOPSChange(r.Context(), t, r.PathValue("id"), rs, s.Login); err != nil {
		b.fail(w, s, t, err)
		return
	}
	pg := b.page(s, t, "Change queued")
	pg.Content = template.HTML(`The worker edits the rule, scans the repository again with the edit, and keeps the change only if the rule's finding is gone and
nothing new appears. <a href="/t/` + template.HTMLEscapeString(t) + `/f/` + template.HTMLEscapeString(r.PathValue("id")) + `">The finding's page</a> shows the
change when it is ready, usually within a minute; open the pull request from there.`)
	render(w, http.StatusAccepted, errorPage, pg)
}
