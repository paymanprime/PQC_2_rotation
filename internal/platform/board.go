package platform

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

// Board is the web interface. Sign-in is GitHub's: the user token is used
// once to learn who the user is and which installations they can see, and
// then dropped. The session is a signed cookie naming the tenants the user
// may open; every page also runs in that tenant's database scope, so a
// session bug alone cannot show another tenant's rows.
type Board struct {
	P        *Platform
	OAuth    ghapp.OAuth
	Key      []byte // session signing key
	BaseURL  string // https://app.example.com
	Lifetime time.Duration
	Now      func() time.Time
	// RunnerURL is the runner endpoint (https://runner.example.com),
	// shown in the instructions for installing a runner.
	RunnerURL string
	// SSOHTTP reaches customers' identity providers; nil means GuardedHTTP.
	SSOHTTP *http.Client
	sso     ssoCache
}

type session struct {
	User    int64    `json:"u"`
	Login   string   `json:"l"`
	Tenants []string `json:"t"`
	Names   []string `json:"n"`
	CSRF    string   `json:"c"`
	Exp     int64    `json:"e"`
	// Stage 5: a sign-in through the tenant's identity provider names one
	// tenant, the person's role in it, and who they are at the provider.
	Via   string   `json:"v,omitempty"` // "sso"; empty for GitHub
	Roles []string `json:"r,omitempty"` // per tenant, "viewer" or "member"; GitHub sign-ins are members
	Iss   string   `json:"i,omitempty"`
	Sub   string   `json:"s,omitempty"`
}

// role is the session's role in a tenant.
func (s session) role(t string) string {
	for i, id := range s.Tenants {
		if id == t && i < len(s.Roles) && s.Roles[i] != "" {
			return s.Roles[i]
		}
	}
	return "member"
}

func (b *Board) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *Board) sign(v []byte) string {
	m := hmac.New(sha256.New, b.Key)
	m.Write(v)
	return base64.RawURLEncoding.EncodeToString(v) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (b *Board) verify(s string) ([]byte, bool) {
	v64, mac64, ok := strings.Cut(s, ".")
	if !ok {
		return nil, false
	}
	v, err1 := base64.RawURLEncoding.DecodeString(v64)
	mac, err2 := base64.RawURLEncoding.DecodeString(mac64)
	if err1 != nil || err2 != nil {
		return nil, false
	}
	m := hmac.New(sha256.New, b.Key)
	m.Write(v)
	return v, hmac.Equal(m.Sum(nil), mac)
}

func random() string {
	x := make([]byte, 24)
	rand.Read(x)
	return base64.RawURLEncoding.EncodeToString(x)
}

func (b *Board) cookie(w http.ResponseWriter, name, value string, age time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(age.Seconds()), HttpOnly: true,
		Secure: strings.HasPrefix(b.BaseURL, "https://"), SameSite: http.SameSiteLaxMode})
}

func (b *Board) session(r *http.Request) (session, bool) {
	c, err := r.Cookie("ap_session")
	if err != nil {
		return session{}, false
	}
	v, ok := b.verify(c.Value)
	var s session
	if !ok || json.Unmarshal(v, &s) != nil || b.now().Unix() > s.Exp {
		return session{}, false
	}
	return s, true
}

func headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

func (b *Board) Routes(webhookSecrets [][]byte) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /github/webhook", b.P.Forwarder(b.P.Receiver(webhookSecrets)))
	mux.HandleFunc("GET /{$}", b.home)
	mux.HandleFunc("GET /login", b.login)
	mux.HandleFunc("GET /callback", b.callback)
	mux.HandleFunc("POST /logout", b.logout)
	mux.HandleFunc("GET /t/{tenant}/{$}", b.queue)
	mux.HandleFunc("GET /t/{tenant}/f/{id}", b.finding)
	mux.HandleFunc("POST /t/{tenant}/f/{id}/answer", b.answer)
	mux.HandleFunc("POST /t/{tenant}/c/{id}/pr", b.requestPR)
	mux.HandleFunc("GET /t/{tenant}/c/{id}/evidence.json", b.evidence)
	mux.HandleFunc("POST /t/{tenant}/aws", b.connectAWS)
	mux.HandleFunc("GET /t/{tenant}/aws/{id}", b.awsConnection)
	mux.HandleFunc("POST /t/{tenant}/aws/{id}/scan", b.scanAWS)
	mux.HandleFunc("POST /t/{tenant}/aws/{id}/remove", b.removeAWS)
	mux.HandleFunc("GET /t/{tenant}/runners", b.runners)
	mux.HandleFunc("POST /t/{tenant}/runners/token", b.runnerToken)
	mux.HandleFunc("POST /t/{tenant}/runners/{id}/revoke", b.revokeRunner)
	mux.HandleFunc("GET /runner-ca.pem", b.runnerCA)
	b.stage4Routes(mux)
	b.rolloutRoutes(mux)
	b.stage5Routes(mux)
	b.stage6Routes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return headers(b.regionGuard(mux))
}

func (b *Board) home(w http.ResponseWriter, r *http.Request) {
	if s, ok := b.session(r); ok && len(s.Tenants) > 0 {
		http.Redirect(w, r, "/t/"+s.Tenants[0]+"/", http.StatusFound)
		return
	}
	render(w, http.StatusOK, signIn, page{Title: "Sign in"})
}

// logout clears the session cookie. It takes a form with the CSRF token,
// so another site cannot sign a person out.
func (b *Board) logout(w http.ResponseWriter, r *http.Request) {
	s, ok := b.session(r)
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if ok && (r.ParseForm() != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(s.CSRF)) != 1) {
		http.Error(w, "form expired; reload the page", http.StatusForbidden)
		return
	}
	b.cookie(w, "ap_session", "", -time.Second)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (b *Board) login(w http.ResponseWriter, r *http.Request) {
	state := random()
	b.cookie(w, "ap_state", state, 10*time.Minute)
	http.Redirect(w, r, b.OAuth.AuthorizeURL(b.BaseURL+"/callback", state), http.StatusFound)
}

func (b *Board) callback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("ap_state")
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.URL.Query().Get("state"))) != 1 {
		http.Error(w, "sign-in expired or started elsewhere; start again", http.StatusBadRequest)
		return
	}
	b.cookie(w, "ap_state", "", -time.Second)
	ctx := r.Context()
	tok, err := b.OAuth.Exchange(ctx, r.URL.Query().Get("code"), b.BaseURL+"/callback")
	if err != nil {
		http.Error(w, "GitHub did not accept the sign-in", http.StatusBadRequest)
		return
	}
	id, err := b.OAuth.Identify(ctx, tok)
	if err != nil {
		http.Error(w, "could not read your GitHub identity", http.StatusBadGateway)
		return
	}
	if b.pendingSetup(w, r, id.UserID, id.Installations) {
		return // a new installation's region is asked for first
	}
	ts, err := b.P.DB.TenantsForUser(ctx, id.UserID, id.Login, id.Installations)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	if host, ok := b.otherRegion(r, id.Installations); ok && len(ts) == 0 {
		http.Redirect(w, r, host+"/login", http.StatusFound)
		return
	}
	if len(ts) == 0 {
		http.Error(w, "no installation of the app is visible to your GitHub account", http.StatusForbidden)
		return
	}
	s := session{User: id.UserID, Login: id.Login, CSRF: random(), Exp: b.now().Add(b.Lifetime).Unix()}
	for _, t := range ts {
		s.Tenants, s.Names = append(s.Tenants, t.ID), append(s.Names, t.Name)
		b.P.audit(ctx, t.ID, id.Login, "auth.signin", "board", map[string]any{"via": "github"}, withIP(r))
	}
	v, _ := json.Marshal(s)
	b.cookie(w, "ap_session", b.sign(v), b.Lifetime)
	http.Redirect(w, r, "/t/"+ts[0].ID+"/", http.StatusFound)
}

// tenant returns the session and the tenant in the path, if the session may
// open it. Another tenant's page is "not found", not "forbidden", so the
// answer does not confirm that it exists.
func (b *Board) tenant(w http.ResponseWriter, r *http.Request) (session, string, bool) {
	s, ok := b.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return s, "", false
	}
	t := r.PathValue("tenant")
	if !slices.Contains(s.Tenants, t) {
		http.NotFound(w, r)
		return s, "", false
	}
	if s.Via == "sso" {
		// The role is read as it is now, so a grant or a demotion applies
		// to open sessions at once; a person the provider no longer
		// vouches for (the provider was replaced) signs in again.
		role, err := b.P.DB.SSORole(r.Context(), t, s.Iss, s.Sub)
		if errors.Is(err, store.ErrNotFound) {
			http.Redirect(w, r, "/sso/"+t+"/login", http.StatusFound)
			return s, "", false
		}
		if err != nil {
			http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
			return s, "", false
		}
		s.Roles = []string{role}
	} else {
		// A tenant that enforces single sign-on is not opened by a GitHub
		// session, including one issued before enforcement was turned on.
		on, err := b.P.DB.SSOEnforced(r.Context(), t)
		if err != nil {
			http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
			return s, "", false
		}
		if on {
			pg := b.page(s, t, "Sign in through your identity provider")
			pg.Content = template.HTML(`This organisation signs in through its identity provider. <a href="/sso/` + template.HTMLEscapeString(t) + `/login">Sign in there</a>.`)
			render(w, http.StatusForbidden, errorPage, pg)
			return s, "", false
		}
	}
	return s, t, true
}

// page is what every page's layout needs.
type page struct {
	Title   string
	Login   string
	Tenant  string
	Name    string
	Others  []store.TenantRef // the other tenants the session may open
	CSRF    string
	Flash   string
	Alert   template.HTML // Stage 6: something the organisation must fix, shown above every page that sets it
	Content any
}

func (b *Board) page(s session, t, title string) page {
	pg := page{Title: title, Login: s.Login, Tenant: t, CSRF: s.CSRF}
	if t != "" && s.role(t) == "viewer" {
		pg.Login += " (viewer)"
	}
	for i, id := range s.Tenants {
		if id == t {
			pg.Name = s.Names[i]
		} else {
			pg.Others = append(pg.Others, store.TenantRef{ID: id, Name: s.Names[i]})
		}
	}
	return pg
}

func render(w http.ResponseWriter, code int, t *template.Template, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	t.ExecuteTemplate(w, "layout", p)
}

// human writes a duration in the largest whole unit: "90 days", "5 minutes".
func human(d time.Duration) string {
	for _, u := range []struct {
		d    time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		if d >= u.d && d%u.d == 0 {
			if n := int64(d / u.d); n != 1 {
				return fmt.Sprintf("%d %ss", n, u.name)
			}
			return "1 " + u.name
		}
	}
	return d.String()
}

var funcs = template.FuncMap{
	"host": func(u string) string {
		if p, err := url.Parse(u); err == nil {
			return p.Host
		}
		return u
	},
	"short": func(sha string) string {
		if len(sha) > 12 {
			return sha[:12]
		}
		return sha
	},
	"sentence": sentence,
	"human":    human,
	"inc":      func(i int) int { return i + 1 },
	"date": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format("2 Jan 2006")
	},
	"badge": func(status string) string {
		switch status {
		case "renewal-will-fail", "failed", "blocked", "stale", "gave-up", "weak", "rolled-back", "rollback", "replace-now", "stopped":
			return "bad"
		case "affected", "assisted", "unverified", "unknown", "quantum-vulnerable", "waiting", "insufficient", "replace", "soak", "marking", "pending":
			return "warn"
		case "change", "verified", "open", "watching", "running", "promote":
			return "go"
		case "merged", "compliant", "pass", "closed", "done", "keep", "connected":
			return "done"
		}
		return "plain"
	},
}

var layout = template.Must(template.New("layout").Funcs(funcs).Parse(`{{define "layout"}}<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · Rotation Autopilot</title>
<style>
:root{--ink:#1d2433;--muted:#5d6678;--line:#e3e6ec;--bg:#f6f7f9;--card:#fff;--accent:#2d5bd7;
--bad:#b42318;--bad-bg:#fdecea;--warn:#9a5b00;--warn-bg:#fff4e0;--go:#1f6f43;--go-bg:#e6f4ec;--done:#475467;--done-bg:#eef0f3}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);background:var(--bg)}
header{background:var(--card);border-bottom:1px solid var(--line)}
.bar{max-width:72rem;margin:0 auto;padding:.7rem 1.25rem;display:flex;gap:.8rem;align-items:center;flex-wrap:wrap}
.brand{font-weight:650;letter-spacing:-.01em;margin-right:auto}.brand small{color:var(--muted);font-weight:400;margin-left:.5rem}
.who{color:var(--muted);font-size:.9rem}
main{max-width:72rem;margin:0 auto;padding:1.5rem 1.25rem 4rem}
h1{font-size:1.5rem;margin:.2rem 0 1rem;letter-spacing:-.015em}h2{font-size:1.1rem;margin:2rem 0 .6rem}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1rem 1.25rem;margin:.75rem 0}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:.55rem .75rem;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600;background:#fafbfc}
tr:last-child td{border-bottom:0}td.num{white-space:nowrap}td{overflow-wrap:anywhere}td code{word-break:break-all}
.b{display:inline-block;border-radius:999px;padding:.05rem .55rem;font-size:.8rem;font-weight:600;white-space:nowrap}
.b.bad{color:var(--bad);background:var(--bad-bg)}.b.warn{color:var(--warn);background:var(--warn-bg)}
.b.go{color:var(--go);background:var(--go-bg)}.b.done,.b.plain{color:var(--done);background:var(--done-bg)}
code,pre{font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre{background:#0f1729;color:#e6e9ef;padding:.9rem 1rem;border-radius:8px;overflow:auto;max-height:32rem}
.muted{color:var(--muted)}.small{font-size:.88rem}
.stats{display:flex;gap:.75rem;flex-wrap:wrap;margin:0 0 1rem}.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:.6rem 1rem;min-width:9rem}
.stat b{display:block;font-size:1.35rem}.stat span{color:var(--muted);font-size:.85rem}
form.inline{display:inline}button{font:inherit;font-weight:600;border:1px solid var(--accent);background:var(--accent);color:#fff;border-radius:7px;padding:.4rem .9rem;cursor:pointer}
button.quiet{background:transparent;color:var(--accent)}button.danger{border-color:var(--bad);background:transparent;color:var(--bad)}
input[type=text],select,textarea{font:inherit;border:1px solid #c9ced8;border-radius:7px;padding:.4rem .6rem;min-width:22rem;max-width:100%;background:#fff}
textarea{font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
label{display:block;font-weight:600;margin:.4rem 0 .25rem}
.checks li{margin:.2rem 0}.ok{color:var(--go)}.no{color:var(--bad)}.flash{background:var(--go-bg);border-color:#b7dfc6}
.err{background:var(--bad-bg);border-color:#f3c1bb}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem;margin:0}dt{color:var(--muted)}dd{margin:0}
</style>
<header><div class="bar"><span class="brand">Rotation Autopilot{{with .Name}}<small>{{.}}</small>{{end}}</span>
{{with .Tenant}}<a class="small" href="/t/{{.}}/">Queue</a><a class="small" href="/t/{{.}}/rollouts">Rollouts</a><a class="small" href="/t/{{.}}/pki">PKI</a><a class="small" href="/t/{{.}}/data">Data</a><a class="small" href="/t/{{.}}/evidence">Evidence</a><a class="small" href="/t/{{.}}/runners">Runners</a><a class="small" href="/t/{{.}}/gitlab">GitLab</a><a class="small" href="/t/{{.}}/releases">Releases</a><a class="small" href="/t/{{.}}/access">Access</a><a class="small" href="/t/{{.}}/audit">Audit</a>{{end}}
{{range .Others}}<a class="small" href="/t/{{.ID}}/">Switch to {{.Name}}</a>{{end}}
{{if .Login}}<span class="who" title="Signed in as {{.Login}}">{{.Login}}</span>
<form class="inline" method="post" action="/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="quiet">Sign out</button></form>{{end}}
</div></header>
<main>{{with .Alert}}<div class="card err">{{.}}</div>{{end}}{{with .Flash}}<div class="card flash">{{.}}</div>{{end}}{{template "content" .}}</main></html>{{end}}`))

func pageTemplate(content string) *template.Template {
	return template.Must(template.Must(layout.Clone()).Parse(`{{define "content"}}` + content + `{{end}}`))
}

var signIn = pageTemplate(`<div class="card" style="max-width:34rem;margin:3rem auto">
<h1>Rotation Autopilot</h1><p>Sign in with GitHub to see the deadline queue of the organisations where the App is installed.</p>
<p><a href="/login"><button>Sign in with GitHub</button></a></p></div>`)

var queuePage = pageTemplate(`{{with .Content}}<h1>Deadline queue</h1>
<div class="stats"><div class="stat"><b>{{.Counts.fail}}</b><span>renewal will fail</span></div>
<div class="stat"><b>{{.Counts.affected}}</b><span>affected by the deadline</span></div>
<div class="stat"><b>{{.Counts.change}}</b><span>key exchange to change</span></div>
<div class="stat"><b>{{.Counts.assisted}}</b><span>need an answer</span></div>
<div class="stat"><b>{{.Counts.ready}}</b><span>changes ready</span></div></div>
{{if .Rows}}<table><tr><th>Due</th><th>Status</th><th>Where</th><th>Now → target</th><th>Change</th></tr>
{{range .Rows}}<tr><td class="num">{{date .Due}}</td><td><span class="b {{badge .Status}}">{{.Status}}</span></td>
<td><a href="f/{{.ID}}">{{.Where}}</a><div class="muted small">{{.Surface}} · {{.Client}}</div></td>
<td class="small"><code>{{.Current}}</code>{{with .Target}} → <code>{{.}}</code>{{end}}</td>
<td>{{with .Change}}<span class="b {{badge .Status}}">{{.Status}}</span>{{if .PR}} <span class="small">#{{.PR}}</span>{{end}}{{end}}</td></tr>{{end}}</table>
{{else}}<div class="card">Nothing on the queue. Scans run when the App is installed and on every push to the default branch.</div>{{end}}

<h2>Repositories</h2>
{{if .Repos}}<table><tr><th>Repository</th><th>Default branch</th></tr>{{range .Repos}}<tr><td>{{.FullName}}</td><td><code>{{.DefaultBranch}}</code></td></tr>{{end}}</table>
{{else}}<div class="card muted">No repositories yet.</div>{{end}}

<h2>AWS accounts</h2>
{{if .AWS}}<table><tr><th>Role</th><th>Regions</th><th>Last scan</th><th></th></tr>
{{range .AWS}}<tr><td><a href="aws/{{.ID}}"><code>{{.RoleARN}}</code></a></td><td class="small">{{range $i, $r := .Regions}}{{if $i}}, {{end}}{{$r}}{{end}}</td>
<td class="small">{{if .LastScan}}{{.LastScan.UTC.Format "2 Jan 2006 15:04"}} UTC{{else}}<span class="muted">not yet: create the role</span>{{end}}</td>
<td><form class="inline" method="post" action="aws/{{.ID}}/scan"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="quiet">Scan now</button></form></td></tr>{{end}}</table>{{end}}
<div class="card"><form method="post" action="aws"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="role">Connect an account: the ARN of a role you will create for us</label>
<input type="text" id="role" name="role_arn" placeholder="arn:aws:iam::111122223333:role/rotation-autopilot-read" required>
<label for="regions">Regions</label><input type="text" id="regions" name="regions" value="us-east-1">
<p><button>Connect</button></p><p class="muted small">Next you get the trust policy to give the role. It names our scanner role and an external
identifier for this organisation; the role needs only AWS's read-only managed policies for ACM, Elastic Load Balancing and CloudFront.
Accounts are scanned once a day.</p></form></div>{{end}}`)

var findingPage = pageTemplate(`{{with .Content}}<p><a href="../">← Deadline queue</a></p>
<h1>{{.F.Rule}}</h1>
<div class="card"><dl><dt>Status</dt><dd><span class="b {{badge .F.Status}}">{{.F.Status}}</span>{{with .F.Due}} · due {{date .}}{{end}}</dd>
<dt>Where</dt><dd>{{.Where}}</dd><dt>Now</dt><dd><code>{{.F.Current}}</code></dd>{{with .F.Target}}<dt>Target</dt><dd><code>{{.}}</code></dd>{{end}}
{{with .Reason}}<dt>Why</dt><dd>{{.}}</dd>{{end}}{{with .Check}}<dt>To settle it</dt><dd><code>{{.}}</code></dd>{{end}}</dl></div>
{{with .Fact}}<div class="card"><form method="post" action="{{$.Content.F.ID}}/answer"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="v">{{.Question}}</label><input type="text" id="v" name="value" placeholder="{{.Example}}" value="{{$.Content.Answered}}" required>
<p><button>Save and scan again</button></p><p class="muted small">Paste the output of the command above. The answer is kept for this repository
and every later scan of it uses it.</p></form></div>{{end}}
{{with .C}}<h2>Change <span class="b {{badge .Status}}">{{.Status}}</span></h2>
{{if eq .Status "unverified"}}<div class="card err">No lab run stands behind <code>{{.Template}}</code> on <code>{{.Server}}</code>, so this change cannot be opened as a pull request yet.
{{if $.Content.Fact}}If the version is not the one the server runs, answer the question above.{{end}}</div>{{end}}
<div class="card"><dl><dt>Template</dt><dd><code>{{.Template}}</code></dd>{{with .Server}}<dt>Server</dt><dd><code>{{.}}</code></dd>{{end}}
{{with $.Content.Lab}}<dt>Lab run</dt><dd><code>{{.ID}}</code>: {{len .Peers}} peers, {{.Where}}, {{.Finished.UTC.Format "2 Jan 2006"}}, {{if .Pass}}<span class="ok">all properties hold</span>{{else if .Verifies}}<span class="ok">the required properties hold</span>{{else}}<span class="no">a property fails</span>{{end}}</dd>{{end}}
{{if .PR}}<dt>{{if eq $.Content.F.Source "gitlab"}}Merge request{{else}}Pull request{{end}}</dt><dd><a href="{{$.Content.PRURL}}">{{$.Content.PRRef}}</a></dd>{{end}}</dl>
<ul class="checks">{{range $.Content.Results}}<li>{{if .Pass}}<span class="ok">✓</span>{{else if .Advisory}}<span class="b warn">advisory</span>{{else}}<span class="no">✗</span>{{end}} <b>{{.Property}}</b>: {{.Detail}}</li>{{end}}</ul></div>
{{if or (eq .Status "verified") (eq .Status "open")}}<form method="post" action="../c/{{.ID}}/pr"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>{{if eq $.Content.F.Source "gitlab"}}{{if .PR}}Update the merge request{{else}}Open a merge request{{end}}{{else}}{{if .PR}}Update the pull request{{else}}Open a pull request{{end}}{{end}}</button></form>{{end}}
<pre>{{.Diff}}</pre>
{{range $.Content.Canaries}}<div class="card">Canary <a href="/t/{{$.Tenant}}/canary/{{.ID}}"><span class="b {{badge .State}}">{{.State}}</span></a>
started {{.CreatedAt.UTC.Format "2 Jan 15:04"}} by {{.CreatedBy}}{{with .Note}}: {{.}}{{end}}</div>{{end}}
{{if $.Content.CanaryForm}}<h2>Watch the rollout</h2><div class="card"><form method="post" action="../c/{{.ID}}/canary"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<p>Deploy the change to a few hosts first. A runner then compares their handshake failures with hosts that do not have it yet,
window by window, and recommends promote, roll back, or a soak when traffic is too thin. Your deployment moves the traffic.</p>
<label for="cs">This step (the hosts that have the change)</label><input type="text" id="cs" name="step" placeholder="web-1 of pool web" required>
<label>Canary arm: runner, nginx access log, nginx error log</label><input type="text" name="canary_runner" placeholder="runner id" style="min-width:10rem" required>
<input type="text" name="canary_access" placeholder="/var/log/nginx/access.log"> <input type="text" name="canary_error" placeholder="/var/log/nginx/error.log">
<label>Control arm: runner, access log, error log</label><input type="text" name="control_runner" placeholder="runner id" style="min-width:10rem" required>
<input type="text" name="control_access"> <input type="text" name="control_error">
<label>For an sshd change instead: sshd's log on the canary and on the control host</label><input type="text" name="canary_sshd"> <input type="text" name="control_sshd">
<details><summary class="small">For a load-balancer change: its connection logs instead of a runner</summary>
<label>AWS connection, region, log bucket and prefix</label><select name="alb_connection">{{range $.Content.AWS}}<option value="{{.ID}}">{{.RoleARN}}</option>{{else}}<option value="">connect an AWS account first</option>{{end}}</select>
<input type="text" name="alb_region" placeholder="eu-west-1" style="min-width:8rem"> <input type="text" name="alb_bucket" placeholder="log bucket" style="min-width:12rem">
<input type="text" name="alb_prefix" placeholder="prefix/AWSLogs/111122223333/elasticloadbalancing/eu-west-1/">
<label>Listener ports: canary and control</label><input type="text" name="alb_canary_port" placeholder="8443" style="min-width:0;width:6rem"> <input type="text" name="alb_control_port" placeholder="443" style="min-width:0;width:6rem">
<p class="muted small">Turn on connection logs for the load balancer, and give the connection's role this policy so the worker can read
them (no runner is involved; connections carry no user agent, so the comparison is pooled):</p><pre>{{$.Content.ALBPolicy}}</pre></details>
<label for="cf">The access log's format (must include $ssl_curve)</label><input type="text" id="cf" name="format" value="{{$.Content.TapFormat}}" style="min-width:40rem">
<label for="cl">Later steps, one per line</label><textarea id="cl" name="later" rows="3" cols="40" placeholder="pool web&#10;region us-east-1"></textarea>
<p><button>Start the canary</button></p><p class="muted small">For the canary's duration, set nginx's error log to level info on both arms:
failed handshakes are logged there. The runner sends counts, never log lines.</p></form></div>{{end}}{{end}}
{{with .E}}<h2>Evidence</h2><div class="card"><dl><dt>Outcome</dt><dd>{{if .Outcome}}<span class="b {{badge .Outcome}}">{{.Outcome}}</span>{{else}}open{{end}}</dd>
{{with .ProbeHost}}<dt>Checked host</dt><dd><code>{{.}}</code>, {{$.Content.E.Probes}} probe(s)</dd>{{end}}
<dt>Digest</dt><dd><code class="small">{{.Digest}}</code></dd></dl>
<p><a href="../c/{{.ChangeID}}/evidence.json">Download the record</a></p></div>{{end}}
{{with .Planner}}<h2>Planner</h2><div class="card">{{if .OK}}<p>No template covers this finding. The planner can ask a model for a one-file change
of at most 12 lines; the change is offered only if it applies exactly and a re-scan clears the finding and adds nothing. The file's
contents, with secrets redacted, go to the model provider.</p>
<form method="post" action="{{$.Content.F.ID}}/plan"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Ask the planner</button></form>
{{else}}<p class="muted">{{.Why}}</p>{{end}}{{with .Last}}<p class="small">Last attempt: {{.}}</p>{{end}}</div>{{end}}{{end}}`)

var awsPage = pageTemplate(`{{with .Content}}<p><a href="/t/{{$.Tenant}}/">← Deadline queue</a></p><h1>AWS account</h1>
<div class="card"><dl><dt>Role</dt><dd><code>{{.C.RoleARN}}</code></dd><dt>Regions</dt><dd>{{range $i, $r := .C.Regions}}{{if $i}}, {{end}}{{$r}}{{end}}</dd>
<dt>Last scan</dt><dd>{{if .C.LastScan}}{{.C.LastScan.UTC.Format "2 Jan 2006 15:04"}} UTC{{else}}not yet{{end}}</dd></dl></div>
<h2>Create the role</h2><p>Create the role <code>{{.C.RoleARN}}</code> with this trust policy, and attach the AWS managed policies
<code>AWSCertificateManagerReadOnly</code>, <code>ElasticLoadBalancingReadOnly</code> and <code>CloudFrontReadOnlyAccess</code>.
The first scan runs once the role exists, then once a day.</p>
<pre>{{.Policy}}</pre>
<p><form class="inline" method="post" action="/t/{{$.Tenant}}/aws/{{.C.ID}}/scan"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Scan now</button></form>
<form class="inline" method="post" action="/t/{{$.Tenant}}/aws/{{.C.ID}}/remove"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="danger">Stop scanning this account</button></form></p>{{end}}`)

var runnersPage = pageTemplate(`{{with .Content}}<h1>Runners</h1>
<p class="muted">A runner is a small agent you install in your network. It connects out to us, never the other way; it probes the
endpoints and reads the logs your allow-list names, and nothing else; it sends back counts, never log lines.</p>
{{if .Runners}}<table><tr><th>Runner</th><th>Version</th><th>May probe</th><th>May read</th><th>Last seen</th><th>Certificate until</th><th></th></tr>
{{range .Runners}}<tr><td><code>{{.ID}}</code><div class="muted small">enrolled {{.EnrolledAt.UTC.Format "2 Jan 2006"}}</div></td><td>{{.Version}}</td>
<td class="small">{{range .Probe}}<code>{{.}}</code> {{else}}<span class="muted">nothing</span>{{end}}</td>
<td class="small">{{range .Logs}}<code>{{.}}</code> {{else}}<span class="muted">nothing</span>{{end}}</td>
<td class="small">{{if .LastSeen}}{{.LastSeen.UTC.Format "2 Jan 15:04"}} UTC{{else}}<span class="muted">never</span>{{end}}</td>
<td class="small">{{if .NotAfter}}{{.NotAfter.UTC.Format "2 Jan 2006"}}{{end}}</td>
<td>{{if .RevokedAt}}<span class="b bad">revoked</span>{{else}}<form class="inline" method="post" action="runners/{{.ID}}/revoke"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="danger">Revoke</button></form>{{end}}</td></tr>{{end}}</table>
{{else}}<div class="card muted">No runner enrolled.</div>{{end}}
<div class="card"><form method="post" action="runners/token"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<p><button>Create an enrolment token</button></p><p class="muted small">A token enrols one runner, once, within a day. It is shown once.
The runner then holds a certificate for this organisation, which it renews itself and which you can revoke here.</p></form></div>
<p class="small">The runner CA certificate: <a href="/runner-ca.pem">runner-ca.pem</a>.</p>{{end}}`)

var tokenPage = pageTemplate(`{{with .Content}}<p><a href="/t/{{$.Tenant}}/runners">← Runners</a></p><h1>Enrolment token</h1>
<div class="card"><p>Valid until {{.Expires.UTC.Format "2 Jan 2006 15:04"}} UTC, for one runner. It is not shown again.</p>
<pre>{{.Token}}</pre></div>
<h2>Install the runner with Helm</h2>
<pre>curl -fsS {{.BaseURL}}/runner-ca.pem -o runner-ca.pem
kubectl create secret generic autopilot-enrolment --from-literal=token='{{.Token}}'
helm install autopilot-runner deploy/helm/autopilot-runner \
  --set controlPlane.url={{.RunnerURL}} \
  --set-file controlPlane.caPEM=runner-ca.pem \
  --set 'allow.probe={*.internal.example.com:443}' \
  --set 'allow.logs={/var/log/nginx/access.log,/var/log/nginx/error.log}'
kubectl delete secret autopilot-enrolment   # once the runner shows on the Runners page</pre>
<p class="muted small">Pin the image to the digest of a signed release and check both signatures first (see the release notes). The
allow-list is yours: we cannot change it, and the runner refuses any job outside it.</p>{{end}}`)

var errorPage = pageTemplate(`<div class="card err">{{.Content}}</div><p><a href="./">Back</a></p>`)

type row struct {
	store.Finding
	Where  string
	Change *store.ChangeSummary
}

func where(f store.Finding) string {
	var l struct {
		Repo, File, Subject string
		Line                int
	}
	json.Unmarshal(f.Location, &l)
	if f.Source == "aws" {
		var a struct{ Region, ARN, Subject string }
		json.Unmarshal(f.Location, &a)
		return "AWS " + a.Region + " " + a.Subject + " " + a.ARN
	}
	if f.Source == "gitlab" {
		return "GitLab " + l.Repo + "/" + l.File + ":" + strconv.Itoa(l.Line) + " " + l.Subject
	}
	return l.Repo + "/" + l.File + ":" + strconv.Itoa(l.Line) + " " + l.Subject
}

type runnerRow struct {
	store.Runner
	Probe, Logs []string
}

func (b *Board) runners(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	rs, err := b.P.DB.Runners(r.Context(), t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	var rows []runnerRow
	for _, x := range rs {
		var a struct{ Probe, Logs []string }
		json.Unmarshal(x.Allow, &a)
		rows = append(rows, runnerRow{x, a.Probe, a.Logs})
	}
	pg := b.page(s, t, "Runners")
	pg.Content = map[string]any{"Runners": rows}
	render(w, http.StatusOK, runnersPage, pg)
}

func (b *Board) runnerToken(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	tok, exp, err := b.P.DB.NewEnrolmentToken(r.Context(), t, 24*time.Hour)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	b.P.audit(r.Context(), t, s.Login, "settings.changed", "runner enrolment token", map[string]any{"expires": exp.UTC().Format(time.RFC3339)}, withIP(r))
	pg := b.page(s, t, "Enrolment token")
	pg.Content = map[string]any{"Token": tok, "Expires": exp, "RunnerURL": b.RunnerURL, "BaseURL": b.BaseURL}
	render(w, http.StatusOK, tokenPage, pg)
}

func (b *Board) revokeRunner(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.DB.RevokeRunner(r.Context(), t, r.PathValue("id"), b.now()); err != nil {
		http.NotFound(w, r)
		return
	}
	b.P.audit(r.Context(), t, s.Login, "connection.removed", "runner:"+r.PathValue("id"), nil, withIP(r))
	http.Redirect(w, r, "/t/"+t+"/runners", http.StatusSeeOther)
}

// runnerCA serves the runner CA certificate: public, and what runners pin.
func (b *Board) runnerCA(w http.ResponseWriter, r *http.Request) {
	_, der, err := b.P.DB.RunnerCA(r.Context())
	if err != nil || der == nil {
		http.Error(w, "the runner CA is not set up yet", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// form checks the CSRF token of a POST in a tenant and parses it.
func (b *Board) form(w http.ResponseWriter, r *http.Request) (session, string, bool) {
	return b.formN(w, r, 4096)
}

// formN is form with a larger body: a pasted ML-DSA CA certificate is
// about 10 KB of PEM.
func (b *Board) formN(w http.ResponseWriter, r *http.Request, limit int64) (session, string, bool) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return s, t, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if r.ParseForm() != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(s.CSRF)) != 1 {
		http.Error(w, "form expired; reload the page", http.StatusForbidden)
		return s, t, false
	}
	// Viewers read; only members change anything (tenant has read the
	// role of a sign-in through the identity provider as it is now).
	if s.role(t) != "member" {
		pg := b.page(s, t, "Viewers cannot make changes")
		pg.Content = "You can read this organisation's board. A member can give you member rights on the Access page."
		render(w, http.StatusForbidden, errorPage, pg)
		return s, t, false
	}
	return s, t, true
}

func (b *Board) queue(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	fs, err := b.P.DB.Queue(ctx, t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	changes, _ := b.P.DB.ChangeSummaries(ctx, t)
	repos, _ := b.P.DB.Repos(ctx, t)
	conns, _ := b.P.DB.AWSConnections(ctx, t)
	counts := map[string]int{}
	var rows []row
	for _, f := range fs {
		rw := row{Finding: f, Where: where(f)}
		if c, ok := changes[f.ID]; ok {
			rw.Change = &c
			if c.Status == "verified" {
				counts["ready"]++
			}
		}
		switch f.Status {
		case "renewal-will-fail":
			counts["fail"]++
		case "affected", "change", "assisted":
			counts[f.Status]++
		}
		rows = append(rows, rw)
	}
	pg := b.page(s, t, "Deadline queue")
	pg.Content = map[string]any{"Rows": rows, "Counts": counts, "Repos": repos, "AWS": conns}
	pg.Alert = b.keyAlert(ctx, t)
	render(w, http.StatusOK, queuePage, pg)
}

func (b *Board) finding(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	f, err := b.P.DB.FindingByID(ctx, t, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	reason, check := detail(f)
	c, _ := b.P.DB.ChangeForFinding(ctx, t, f.ID)
	content := map[string]any{"F": f, "Where": where(f), "C": c, "Reason": reason, "Check": check}
	// An answer is asked for when the finding waits on one, or when its
	// change cannot be verified for want of an exact version.
	if spec, ok := factFor(f.Client); ok && f.Source == "repo" &&
		(f.Status == "assisted" || c != nil && c.Status == "unverified" && (c.Server == "unknown" || strings.Contains(c.Server, ">="))) {
		content["Fact"] = spec
		if fs, err := b.P.DB.Facts(ctx, t, f.RepoID); err == nil {
			content["Answered"] = fs[spec.Key]
		}
	}
	if c != nil {
		var results []verify.Result
		json.Unmarshal(c.Results, &results)
		content["Results"] = results
		if c.LabRun != "" && b.P.Labs != nil {
			if run, ok := b.P.Labs.ByID(c.LabRun); ok {
				content["Lab"] = run
			}
		}
		if c.PR != 0 {
			var l struct{ Repo, Web string }
			json.Unmarshal(f.Location, &l)
			content["PRURL"], content["PRRef"] = fmt.Sprintf("%s/%s/pull/%d", strings.TrimSuffix(b.OAuth.WebBase, "/"), l.Repo, c.PR), fmt.Sprintf("#%d", c.PR)
			if f.Source == "gitlab" {
				content["PRURL"], content["PRRef"] = fmt.Sprintf("%s/-/merge_requests/%d", l.Web, c.PR), fmt.Sprintf("!%d", c.PR)
			}
		}
		if e, err := b.P.DB.EvidenceFor(ctx, t, c.ID); err == nil {
			content["E"] = e
		}
		cs, _ := b.P.DB.Canaries(ctx, t, c.ID)
		content["Canaries"] = cs
		active := false
		for _, x := range cs {
			active = active || x.State == "marking" || x.State == "watching" || x.State == "soak" || x.State == "waiting"
		}
		if strings.HasPrefix(c.Template, "kex/") && (c.Status == "open" || c.Status == "merged") && !active {
			content["CanaryForm"], content["TapFormat"] = true, TapFormat
			content["AWS"], _ = b.P.DB.AWSConnections(ctx, t)
			pol, _ := json.MarshalIndent(ALBReadPolicy("<log bucket>", "<prefix>"), "", "  ")
			content["ALBPolicy"] = string(pol)
		}
	}
	if ps, err := b.P.DB.Planner(ctx, t); err == nil && f.Source == "repo" {
		ok, why := Plannable(f, c)
		pl := map[string]any{"OK": ok && ps.Enabled, "Why": why}
		if ok && !ps.Enabled {
			pl["Why"] = "No template covers this finding. The planner is off for this organisation; it can be turned on from the Evidence page."
		}
		if recs, err := b.P.DB.EvidenceWhere(ctx, t, "planner/"+f.ID+"/", ""); err == nil && len(recs) > 0 {
			pl["Last"] = plannerSummary(recs[len(recs)-1])
		}
		if ok || pl["Last"] != nil {
			content["Planner"] = pl
		}
	}
	pg := b.page(s, t, f.Rule)
	pg.Content = content
	if r.URL.Query().Get("answered") != "" {
		pg.Flash = "Answer saved: " + r.URL.Query().Get("answered") + ". A scan of the repository is queued and this page shows its result when it is done."
	}
	render(w, http.StatusOK, findingPage, pg)
}

func (b *Board) answer(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	norm, err := b.P.Answer(r.Context(), t, r.PathValue("id"), strings.TrimSpace(r.PostForm.Get("value")), s.Login)
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, ErrAnswer):
		pg := b.page(s, t, "Answer refused")
		pg.Content = err.Error()
		render(w, http.StatusBadRequest, errorPage, pg)
	case err != nil:
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
	default:
		http.Redirect(w, r, "/t/"+t+"/f/"+r.PathValue("id")+"?answered="+url.QueryEscape(norm), http.StatusSeeOther)
	}
}

func (b *Board) requestPR(w http.ResponseWriter, r *http.Request) {
	_, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.RequestPR(r.Context(), t, r.PathValue("id")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/", http.StatusSeeOther)
}

// evidence serves a change's sealed record as a download.
func (b *Board) evidence(w http.ResponseWriter, r *http.Request) {
	_, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	e, err := b.P.DB.EvidenceFor(r.Context(), t, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	var pretty bytes.Buffer
	json.Indent(&pretty, e.Record, "", "  ")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="evidence-`+e.ChangeID+`.json"`)
	pretty.WriteByte('\n')
	w.Write(pretty.Bytes())
}

var roleARN = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)

// connectAWS records the role the customer will create and shows the
// trust policy to give it: our account as principal, the tenant's external
// identifier as a condition, and the AWS-managed read-only policies for
// ACM, ELB and CloudFront. A scan is queued; it fails until the role exists.
func (b *Board) connectAWS(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	arn := strings.TrimSpace(r.PostForm.Get("role_arn"))
	if !roleARN.MatchString(arn) {
		pg := b.page(s, t, "Not a role ARN")
		pg.Content = "That is not an IAM role ARN. It looks like arn:aws:iam::111122223333:role/rotation-autopilot-read."
		render(w, http.StatusBadRequest, errorPage, pg)
		return
	}
	var regions []string
	for _, x := range strings.Fields(strings.ReplaceAll(r.PostForm.Get("regions"), ",", " ")) {
		if regionName.MatchString(x) && len(regions) < 30 && !slices.Contains(regions, x) {
			regions = append(regions, x)
		}
	}
	if len(regions) == 0 {
		regions = []string{"us-east-1"}
	}
	c, err := b.P.DB.AddAWSConnection(r.Context(), t, arn, regions...)
	if err != nil {
		http.Error(w, "could not save the connection", http.StatusInternalServerError)
		return
	}
	b.P.DB.Enqueue(r.Context(), t, "scan.cloud", c.ID+"/initial", cloudPayload{Connection: c.ID})
	b.P.audit(r.Context(), t, s.Login, "connection.added", "aws:"+c.ID, map[string]any{"role": arn, "regions": regions}, withIP(r))
	b.showAWS(w, s, t, c, "")
}

func (b *Board) showAWS(w http.ResponseWriter, s session, t string, c store.AWSConnection, flash string) {
	policy, _ := json.MarshalIndent(TrustPolicy(b.P.Scanner, c.ExternalID), "", "  ")
	pg := b.page(s, t, "AWS account")
	pg.Flash = flash
	pg.Content = map[string]any{"C": c, "Policy": string(policy)}
	render(w, http.StatusOK, awsPage, pg)
}

func (b *Board) awsConnection(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	c, err := b.P.DB.AWSConnectionByID(r.Context(), t, r.PathValue("id"))
	if err != nil || c.Removed {
		http.NotFound(w, r)
		return
	}
	b.showAWS(w, s, t, c, "")
}

func (b *Board) scanAWS(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.ScanNow(r.Context(), t, r.PathValue("id")); err != nil {
		http.NotFound(w, r)
		return
	}
	c, _ := b.P.DB.AWSConnectionByID(r.Context(), t, r.PathValue("id"))
	b.showAWS(w, s, t, c, "A scan is queued.")
}

func (b *Board) removeAWS(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	if err := b.P.DB.RemoveAWSConnection(r.Context(), t, r.PathValue("id"), b.now()); err != nil {
		http.NotFound(w, r)
		return
	}
	b.P.audit(r.Context(), t, s.Login, "connection.removed", "aws:"+r.PathValue("id"), nil, withIP(r))
	http.Redirect(w, r, "/t/"+t+"/", http.StatusSeeOther)
}

var regionName = regexp.MustCompile(`^[a-z]{2}(-gov)?-[a-z]+-[0-9]$`)

// TrustPolicy is the role's trust policy for one connection.
func TrustPolicy(scanner, externalID string) map[string]any {
	return map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{{
			"Effect":    "Allow",
			"Principal": map[string]string{"AWS": scanner},
			"Action":    "sts:AssumeRole",
			"Condition": map[string]any{"StringEquals": map[string]string{"sts:ExternalId": externalID}},
		}},
	}
}
