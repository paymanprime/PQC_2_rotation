package platform

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/gitlab"
	"github.com/paymanprime/rotation_pqc/internal/region"
	"github.com/paymanprime/rotation_pqc/internal/resign"
	"github.com/paymanprime/rotation_pqc/internal/sso"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

func (b *Board) stage5Routes(mux *http.ServeMux) {
	// Single sign-on (S5.3).
	mux.HandleFunc("GET /sso/{tenant}/login", b.ssoLogin)
	mux.HandleFunc("GET /sso/callback", b.ssoCallback)
	mux.HandleFunc("GET /t/{tenant}/access", b.accessPage)
	mux.HandleFunc("POST /t/{tenant}/access/sso", b.setSSO)
	mux.HandleFunc("POST /t/{tenant}/access/enforce", b.setEnforced)
	mux.HandleFunc("POST /t/{tenant}/access/role", b.setRole)
	// GitLab (S5.2).
	mux.HandleFunc("POST /gitlab/webhook/{connection}", b.P.GitLabWebhook)
	mux.HandleFunc("GET /t/{tenant}/gitlab", b.gitlabPage)
	mux.HandleFunc("POST /t/{tenant}/gitlab", b.connectGitLab)
	mux.HandleFunc("POST /t/{tenant}/gitlab/{id}/rescan", b.rescanGitLab)
	mux.HandleFunc("POST /t/{tenant}/gitlab/{id}/remove", b.removeGitLab)
	// Re-signing (S5.9).
	mux.HandleFunc("GET /t/{tenant}/releases", b.releasesPage)
	mux.HandleFunc("POST /t/{tenant}/releases", b.addRelease)
	mux.HandleFunc("GET /t/{tenant}/releases/{id}", b.releasePage)
	// Regions (S5.6).
	mux.HandleFunc("GET /github/setup", b.githubSetup)
	mux.HandleFunc("POST /github/setup", b.chooseRegion)
	mux.HandleFunc("POST /internal/directory", b.directory)
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// --- Single sign-on -------------------------------------------------------

// MaxSSOSession is the longest a sign-in through an identity provider
// lasts; the provider is asked again after it.
const MaxSSOSession = 12 * time.Hour

type ssoCache struct {
	mu    sync.Mutex
	conns map[string]*sso.Connection
}

// ssoConn returns the relying party for a tenant's provider. It is kept
// while the provider's settings are unchanged, so discovery and keys are
// fetched once.
func (b *Board) ssoConn(t string, c store.SSOConnection) (*sso.Connection, error) {
	key := t + "|" + c.Issuer + "|" + c.ClientID + "|" + c.ChangedAt.UTC().Format(time.RFC3339Nano)
	b.sso.mu.Lock()
	defer b.sso.mu.Unlock()
	if sc, ok := b.sso.conns[key]; ok {
		return sc, nil
	}
	if b.P.Seal == nil {
		return nil, errors.New("no data keys (DATA_KEYS)")
	}
	secret, err := b.P.Seal.Open(SSOSecretOwner(t), c.SecretSealed)
	if err != nil {
		return nil, err
	}
	hc := b.SSOHTTP
	if hc == nil {
		if hc, err = GuardedHTTP(""); err != nil {
			return nil, err
		}
	}
	sc := &sso.Connection{Tenant: t, Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: string(secret),
		RedirectURL: b.BaseURL + "/sso/callback", AllowedDomains: c.AllowedDomains, HTTP: hc, Now: b.Now}
	if b.sso.conns == nil {
		b.sso.conns = map[string]*sso.Connection{}
	}
	for k := range b.sso.conns {
		if strings.HasPrefix(k, t+"|") {
			delete(b.sso.conns, k) // the provider changed
		}
	}
	b.sso.conns[key] = sc
	return sc, nil
}

func (b *Board) ssoLogin(w http.ResponseWriter, r *http.Request) {
	t := r.PathValue("tenant")
	if !uuidRe.MatchString(t) {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	c, err := b.P.DB.SSO(ctx, t)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	sc, err := b.ssoConn(t, c)
	if err != nil {
		http.Error(w, "single sign-on is not available", http.StatusServiceUnavailable)
		return
	}
	u, pend, err := sc.Begin(ctx)
	if err != nil {
		http.Error(w, "the identity provider could not be reached", http.StatusBadGateway)
		return
	}
	browser := random()
	if err := b.P.DB.PutPending(ctx, t, pend.State, browser, pend.Nonce, pend.Verifier); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	b.cookie(w, "ap_sso", browser, 10*time.Minute)
	http.Redirect(w, r, u, http.StatusFound)
}

func (b *Board) ssoCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ck, err := r.Cookie("ap_sso")
	q := r.URL.Query()
	if err != nil || q.Get("state") == "" {
		http.Error(w, "sign-in expired or started elsewhere; start again", http.StatusBadRequest)
		return
	}
	b.cookie(w, "ap_sso", "", -time.Second)
	p, err := b.P.DB.TakePending(ctx, q.Get("state"), ck.Value)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "sign-in expired, already used or started elsewhere; start again", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	c, err := b.P.DB.SSO(ctx, p.Tenant)
	if err != nil {
		http.Error(w, "single sign-on is not set up", http.StatusBadRequest)
		return
	}
	sc, err := b.ssoConn(p.Tenant, c)
	if err != nil {
		http.Error(w, "single sign-on is not available", http.StatusServiceUnavailable)
		return
	}
	id, err := sc.Complete(ctx, &sso.Pending{State: q.Get("state"), Nonce: p.Nonce, Verifier: p.Verifier, Created: p.Created}, q)
	if err != nil {
		msg, why := "the identity provider's answer was refused", "answer refused"
		if errors.Is(err, sso.ErrDomain) {
			msg, why = "your e-mail address is not in a domain this organisation allows", "domain not allowed"
		}
		b.P.audit(ctx, p.Tenant, "system", "auth.signin_failed", "board", map[string]any{"via": "sso", "reason": why}, withIP(r))
		http.Error(w, msg, http.StatusForbidden)
		return
	}
	now := b.now()
	role, err := b.P.DB.SignedIn(ctx, p.Tenant, id.Issuer, id.Subject, id.Email, now)
	if errors.Is(err, store.ErrNotProvisioned) {
		// Stage 6: with SCIM on, only people the directory has assigned
		// and not deactivated sign in.
		b.P.audit(ctx, p.Tenant, id.Email, "auth.signin_failed", "board", map[string]any{"via": "sso", "reason": "not provisioned by the directory"}, withIP(r))
		http.Error(w, "your organisation's directory has not given you access to Rotation Autopilot; ask its administrator", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	b.P.audit(ctx, p.Tenant, id.Email, "auth.signin", "board", map[string]any{"via": "sso", "role": role}, withIP(r))
	name, _ := b.P.DB.TenantName(ctx, p.Tenant)
	life := min(b.Lifetime, MaxSSOSession)
	s := session{Login: id.Email, Tenants: []string{p.Tenant}, Names: []string{name}, Roles: []string{role}, CSRF: random(),
		Exp: now.Add(life).Unix(), Via: "sso", Iss: id.Issuer, Sub: id.Subject}
	v, _ := json.Marshal(s)
	b.cookie(w, "ap_session", b.sign(v), life)
	http.Redirect(w, r, "/t/"+p.Tenant+"/", http.StatusFound)
}

var accessPage = pageTemplate(`{{with .Content}}<h1>Access</h1>
<p class="muted">Who can open this organisation's board. People who can see a GitHub installation of the App are members. With single
sign-on, your identity provider decides who signs in; a first sign-in joins as a viewer, who can read but not change anything, until a
member grants member rights. Every change on this page is a record in the evidence chain.</p>
<h2>Single sign-on</h2>
{{if .SSO}}<div class="card"><dl><dt>Provider</dt><dd><code>{{.SSO.Issuer}}</code></dd><dt>Client</dt><dd><code>{{.SSO.ClientID}}</code></dd>
<dt>Domains</dt><dd>{{range $i, $d := .SSO.AllowedDomains}}{{if $i}}, {{end}}{{$d}}{{end}}</dd>
<dt>Sign-in link</dt><dd><code>{{.LoginURL}}</code></dd>
<dt>Enforced</dt><dd>{{if .SSO.Enforced}}<span class="b done">yes</span>: GitHub sign-in no longer opens this organisation{{else}}<span class="b warn">no</span>: GitHub sign-in still works{{end}}</dd>
<dt>Changed</dt><dd class="small">{{.SSO.ChangedAt.UTC.Format "2 Jan 2006 15:04"}} UTC by {{.SSO.ChangedBy}}</dd></dl>
{{if .ViaSSO}}<form method="post" action="access/enforce"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="on" value="{{if .SSO.Enforced}}0{{else}}1{{end}}">
<p><button{{if .SSO.Enforced}} class="danger"{{end}}>{{if .SSO.Enforced}}Stop enforcing single sign-on{{else}}Enforce single sign-on{{end}}</button></p></form>
{{else}}<p class="muted small">Enforcement is turned on or off only from a session signed in through the provider, so that a provider that does not work cannot lock everyone out.
<a href="/sso/{{$.Tenant}}/login">Sign in through it</a>.</p>{{end}}</div>
{{if .People}}<table><tr><th>Person</th><th>Role</th><th>First and last sign-in</th><th></th></tr>
{{range .People}}<tr><td>{{.Email}}<div class="muted small"><code>{{.Subject}}</code></div></td><td><span class="b {{if eq .Role "member"}}go{{else if eq .Role "no access"}}bad{{else}}plain{{end}}">{{.Role}}</span></td>
<td class="small">{{.FirstLogin.UTC.Format "2 Jan 2006"}} · {{.LastLogin.UTC.Format "2 Jan 2006 15:04"}}</td>
<td>{{if $.Content.SCIM}}<span class="muted small">set by your directory</span>{{else}}<form class="inline" method="post" action="access/role"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="issuer" value="{{.Issuer}}">
<input type="hidden" name="subject" value="{{.Subject}}"><input type="hidden" name="role" value="{{if eq .Role "member"}}viewer{{else}}member{{end}}">
<button class="quiet">{{if eq .Role "member"}}Make viewer{{else}}Make member{{end}}</button></form>{{end}}</td></tr>{{end}}</table>{{end}}
<h2>Provisioning from your directory (SCIM)</h2>
<p class="muted small">With SCIM, your directory decides who may sign in and with which role: only people it has assigned to the
application sign in through the provider, people in the members group are members and everyone else it assigns is a viewer.
Deactivating someone there ends their sessions at the next request and revokes the API tokens they made. Tested with Okta and Microsoft Entra ID.</p>
{{with .SCIM}}<div class="card"><dl><dt>Endpoint</dt><dd><code>{{$.Content.SCIMURL}}</code></dd>
<dt>Members group</dt><dd>{{.MemberGroup}}</dd><dt>People</dt><dd>{{.Active}} active of {{.Users}} provisioned</dd>
<dt>Tokens</dt><dd>{{if .Tokens}}{{.Tokens}} in use{{else}}<span class="b warn">none</span>: the directory cannot send changes{{end}}</dd>
<dt>Changed</dt><dd class="small">{{.ChangedAt.UTC.Format "2 Jan 2006 15:04"}} UTC by {{.ChangedBy}}</dd></dl>
{{if .Tokens}}<form method="post" action="access/scim/revoke"><input type="hidden" name="csrf" value="{{$.CSRF}}"><p><button class="danger">Revoke the SCIM tokens</button></p></form>{{end}}</div>
{{with $.Content.SCIMUsers}}<table><tr><th>Directory user</th><th>State</th><th>Role</th></tr>
{{range .}}<tr><td>{{.UserName}}{{if ne .Email .UserName}}<div class="muted small">{{.Email}}</div>{{end}}</td>
<td>{{if .Active}}<span class="b done">active</span>{{else}}<span class="b bad">deactivated</span>{{end}}</td>
<td><span class="b {{if .Member}}go{{else}}plain{{end}}">{{if .Member}}member{{else}}viewer{{end}}</span></td></tr>{{end}}</table>{{end}}{{end}}
<div class="card"><form method="post" action="access/scim"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="mg">Group whose people are members</label><input type="text" id="mg" name="member_group" value="{{with .SCIM}}{{.MemberGroup}}{{else}}Autopilot members{{end}}">
<p><button>{{if .SCIM}}Issue a new token{{else}}Turn on SCIM{{end}}</button></p>
<p class="muted small">The token is shown once. {{if .SCIM}}Older tokens keep working until you revoke them.{{else}}From the moment it is
on, a person the directory has not assigned cannot sign in through the provider, so set up provisioning in the directory straight away.{{end}}</p></form></div>
{{end}}
<div class="card"><form method="post" action="access/sso"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<p><b>{{if .SSO}}Replace the identity provider{{else}}Connect an OpenID Connect identity provider{{end}}</b></p>
<label for="iss">Issuer</label><input type="text" id="iss" name="issuer" placeholder="https://login.example.com" required>
<label for="cid">Client ID</label><input type="text" id="cid" name="client_id" required>
<label for="sec">Client secret</label><input type="text" id="sec" name="client_secret" autocomplete="off" required>
<label for="dom">E-mail domains that may sign in, comma-separated</label><input type="text" id="dom" name="domains" placeholder="example.com" required>
<p><button>Save</button></p><p class="muted small">Register <code>{{.Callback}}</code> as the redirect URI. The provider must return a verified
<code>email</code> claim. The secret is stored encrypted. Saving turns enforcement off until it is turned on again from a sign-in through
the new provider. SAML providers are not supported yet.</p></form></div>{{end}}`)

func (b *Board) accessPage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	content := map[string]any{"LoginURL": b.BaseURL + "/sso/" + t + "/login", "Callback": b.BaseURL + "/sso/callback", "ViaSSO": s.Via == "sso"}
	if c, err := b.P.DB.SSO(ctx, t); err == nil {
		content["SSO"] = c
		content["People"], _ = b.P.DB.SSOIdentities(ctx, t)
		if sc, err := b.P.DB.SCIM(ctx, t); err == nil {
			content["SCIM"], content["SCIMURL"] = sc, b.BaseURL+"/scim/v2"
			content["SCIMUsers"], _ = b.P.DB.SCIMUsers(ctx, t, 200)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	pg := b.page(s, t, "Access")
	pg.Content = content
	pg.Flash = r.URL.Query().Get("done")
	render(w, http.StatusOK, accessPage, pg)
}

var domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func (b *Board) say(w http.ResponseWriter, s session, t, msg string) {
	pg := b.page(s, t, "Not done")
	pg.Content = msg
	render(w, http.StatusBadRequest, errorPage, pg)
}

func (b *Board) setSSO(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	iss := strings.TrimSpace(f.Get("issuer"))
	u, err := url.Parse(iss)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		b.say(w, s, t, "The issuer must be an https URL with no query or fragment, exactly as the provider names itself.")
		return
	}
	cid, secret := strings.TrimSpace(f.Get("client_id")), strings.TrimSpace(f.Get("client_secret"))
	if cid == "" || len(cid) > 255 || secret == "" || len(secret) > 1024 {
		b.say(w, s, t, "Both the client ID and the client secret are needed.")
		return
	}
	var domains []string
	for _, d := range strings.Split(strings.ToLower(f.Get("domains")), ",") {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		if !domainRe.MatchString(d) {
			b.say(w, s, t, fmt.Sprintf("%q is not a domain name.", d))
			return
		}
		domains = append(domains, d)
	}
	if len(domains) == 0 || len(domains) > 20 {
		b.say(w, s, t, "Name between one and twenty e-mail domains.")
		return
	}
	if b.P.Seal == nil {
		b.say(w, s, t, "Single sign-on needs the service's data keys, which are not configured.")
		return
	}
	sealed, err := b.P.Seal.Seal(SSOSecretOwner(t), []byte(secret))
	if err != nil {
		http.Error(w, "could not store the secret", http.StatusInternalServerError)
		return
	}
	err = b.P.DB.SetSSO(r.Context(), t, store.SSOConnection{Issuer: iss, ClientID: cid, SecretSealed: sealed, AllowedDomains: domains, ChangedBy: s.Login}, b.now())
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/access?done="+url.QueryEscape("Identity provider saved. Sign in through it to check it works, then turn enforcement on."), http.StatusSeeOther)
}

func (b *Board) setEnforced(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	c, err := b.P.DB.SSO(r.Context(), t)
	if err != nil {
		b.fail(w, s, t, err)
		return
	}
	if s.Via != "sso" || s.Iss != c.Issuer {
		pg := b.page(s, t, "Sign in through the provider first")
		pg.Content = "Single sign-on enforcement is changed only from a session signed in through the current identity provider."
		render(w, http.StatusForbidden, errorPage, pg)
		return
	}
	on := r.PostForm.Get("on") == "1"
	if err := b.P.DB.SetSSOEnforced(r.Context(), t, on, s.Login, b.now()); err != nil {
		b.fail(w, s, t, err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/access", http.StatusSeeOther)
}

func (b *Board) setRole(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	role := f.Get("role")
	if role != "viewer" && role != "member" {
		b.say(w, s, t, "A role is viewer or member.")
		return
	}
	if _, err := b.P.DB.SCIM(r.Context(), t); err == nil {
		b.say(w, s, t, "Your directory manages roles through SCIM: add the person to, or remove them from, the members group there.")
		return
	}
	if err := b.P.DB.SetSSORole(r.Context(), t, f.Get("issuer"), f.Get("subject"), role, s.Login, b.now()); err != nil {
		b.fail(w, s, t, err)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/access", http.StatusSeeOther)
}

// --- GitLab ---------------------------------------------------------------

var gitlabPage = pageTemplate(`{{with .Content}}<h1>GitLab</h1>
<p class="muted">Connect a GitLab group (or one project) on GitLab.com or your own instance. The product registers its own webhook on
each project, scans the default branch on every push, and proposes changes as merge requests from its own branch, with a commit status
carrying the verification. It never pushes to the default branch, never edits CI configuration and never merges.</p>
{{if .Conns}}<table><tr><th>Namespace</th><th>Instance</th><th>State</th><th>Token</th><th></th></tr>
{{range .Conns}}<tr><td><code>{{.Namespace}}</code><div class="muted small">{{.Kind}} · added by {{.CreatedBy}}</div></td><td class="small">{{host .BaseURL}}</td>
<td><span class="b {{badge .State}}">{{.State}}</span><div class="small">{{.Note}}</div></td>
<td class="small">{{with .ExpiresAt}}{{if call $.Content.Soon .}}<span class="b warn">expires {{.UTC.Format "2 Jan 2006"}}</span>{{else}}until {{.UTC.Format "2 Jan 2006"}}{{end}}{{else}}<span class="muted">no expiry known</span>{{end}}</td>
<td><form class="inline" method="post" action="gitlab/{{.ID}}/rescan"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="quiet">Look again</button></form>
<form class="inline" method="post" action="gitlab/{{.ID}}/remove"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="danger">Remove</button></form></td></tr>{{end}}</table>{{end}}
{{if .Projects}}<h2>Projects</h2><table><tr><th>Project</th><th>Default branch</th><th>Webhook</th><th>Last scanned</th></tr>
{{range .Projects}}{{if not .Removed}}<tr><td><a href="{{.WebURL}}">{{.Path}}</a></td><td><code>{{.DefaultBranch}}</code></td>
<td>{{if .HookID}}<span class="b done">registered</span>{{else}}<span class="b warn">none</span>{{end}}</td><td class="small"><code>{{short .LastScannedSHA}}</code></td></tr>{{end}}{{end}}</table>{{end}}
<h2>Connect</h2><div class="card"><form method="post" action="gitlab"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="gb">Instance</label><input type="text" id="gb" name="base_url" value="https://gitlab.com">
<label for="gn">Group or project path</label><input type="text" id="gn" name="namespace" placeholder="acme/platform" required>
<label for="gk">Token type</label><select id="gk" name="kind"><option value="group_token">group access token</option><option value="project_token">project access token</option></select>
<label for="gt">Token</label><input type="text" id="gt" name="token" autocomplete="off" required>
<label for="ge">Token expiry, if GitLab does not say (YYYY-MM-DD)</label><input type="text" id="ge" name="expires" placeholder="2027-12-31">
<label for="gs">Webhook signing token, if you set one on the hooks (whsec_…)</label><input type="text" id="gs" name="signing" autocomplete="off">
<label for="gc">Your instance's CA certificate, if it is private (PEM)</label><textarea id="gc" name="ca" rows="3" cols="60"></textarea>
<p><button>Connect</button></p><p class="muted small">The token needs the Maintainer role and the <code>api</code> scope: Maintainer to register
webhooks, <code>api</code> to commit to the product's branch and open merge requests. It is stored encrypted and used only by the
workers. Self-managed instances must be reachable from the internet on port 443.</p></form></div>{{end}}`)

func (b *Board) gitlabPage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	conns, err := b.P.DB.GitLabConnections(ctx, t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	projects, _ := b.P.DB.GitLabProjects(ctx, t)
	now := b.now()
	pg := b.page(s, t, "GitLab")
	pg.Content = map[string]any{"Conns": conns, "Projects": projects,
		"Soon": func(e *time.Time) bool { return e != nil && e.Sub(now) < 30*24*time.Hour }}
	if r.URL.Query().Get("connected") != "" {
		pg.Flash = "Connected. The token is being checked and the projects found; this page shows the result in a minute."
	}
	render(w, http.StatusOK, gitlabPage, pg)
}

var namespaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

// GitLabBase normalises an instance URL to its API base.
func GitLabBase(in string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(in))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the instance must be an https URL")
	}
	path := strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), "/api/v4")
	return "https://" + u.Host + strings.TrimSuffix(path, "/") + "/api/v4", nil
}

func (b *Board) connectGitLab(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.formN(w, r, 64<<10)
	if !ok {
		return
	}
	f := r.PostForm
	base, err := GitLabBase(f.Get("base_url"))
	if err != nil {
		b.say(w, s, t, "The instance must be an https URL, such as https://gitlab.com or https://gitlab.example.com.")
		return
	}
	ns := strings.Trim(strings.TrimSpace(f.Get("namespace")), "/")
	if !namespaceRe.MatchString(ns) || len(ns) > 255 || slices.ContainsFunc(strings.Split(ns, "/"), func(seg string) bool { return strings.Trim(seg, ".") == "" }) {
		b.say(w, s, t, "The group or project path looks like acme/platform.")
		return
	}
	kind := f.Get("kind")
	if kind != "group_token" && kind != "project_token" {
		b.say(w, s, t, "Choose a group or a project access token.")
		return
	}
	tok := strings.TrimSpace(f.Get("token"))
	if tok == "" || len(tok) > 1024 || strings.ContainsAny(tok, " \t\r\n") {
		b.say(w, s, t, "Paste the token itself.")
		return
	}
	signing := strings.TrimSpace(f.Get("signing"))
	if signing != "" {
		if _, err := gitlab.SigningKey(signing); err != nil {
			b.say(w, s, t, "A signing token starts with whsec_ followed by base64.")
			return
		}
	}
	ca := strings.TrimSpace(f.Get("ca"))
	if ca != "" {
		if blk, _ := pem.Decode([]byte(ca)); blk == nil || blk.Type != "CERTIFICATE" {
			b.say(w, s, t, "The CA certificate must be PEM.")
			return
		}
	}
	var exp *time.Time
	if e := strings.TrimSpace(f.Get("expires")); e != "" {
		d, err := time.Parse("2006-01-02", e)
		if err != nil {
			b.say(w, s, t, "The expiry is a date like 2027-12-31.")
			return
		}
		exp = &d
	}
	if b.P.Seal == nil {
		b.say(w, s, t, "GitLab connections need the service's data keys, which are not configured.")
		return
	}
	ctx := r.Context()
	id, err := b.P.DB.NewGitLabID(ctx)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	c := store.GitLabConnection{ID: id, BaseURL: base, Namespace: ns, Kind: kind, CAPEM: ca, ExpiresAt: exp, CreatedBy: s.Login}
	if c.TokenSealed, err = b.P.Seal.Seal(GitLabTokenOwner(t, id), []byte(tok)); err != nil {
		http.Error(w, "could not store the token", http.StatusInternalServerError)
		return
	}
	if signing != "" {
		if c.SigningSealed, err = b.P.Seal.Seal(GitLabSigningOwner(t, id), []byte(signing)); err != nil {
			http.Error(w, "could not store the token", http.StatusInternalServerError)
			return
		}
	}
	if err := b.P.DB.AddGitLabConnection(ctx, t, c); err != nil {
		if strings.Contains(err.Error(), "already connected") {
			b.say(w, s, t, sentence(err.Error()))
			return
		}
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := b.P.DB.Enqueue(ctx, t, "gitlab.connect", id, glConnectPayload{id}); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/gitlab?connected=1", http.StatusSeeOther)
}

func (b *Board) rescanGitLab(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := b.P.DB.GitLabConnectionByID(r.Context(), t, id); err != nil {
		b.fail(w, s, t, err)
		return
	}
	if _, err := b.P.DB.Enqueue(r.Context(), t, "gitlab.connect", fmt.Sprintf("%s/%d", id, b.now().UnixNano()), glConnectPayload{id}); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/gitlab?connected=1", http.StatusSeeOther)
}

func (b *Board) removeGitLab(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.form(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := b.P.DB.GitLabConnectionByID(r.Context(), t, id); err != nil {
		b.fail(w, s, t, err)
		return
	}
	if err := b.P.DB.RemoveGitLabConnection(r.Context(), t, id, s.Login, b.now()); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	pg := b.page(s, t, "GitLab connection removed")
	pg.Content = "The connection is removed and its token discarded. Revoke the token in GitLab too; the webhooks the product registered then fail, and you can delete them from each project's settings."
	render(w, http.StatusOK, errorPage, pg)
}

// --- Releases ---------------------------------------------------------------

var releasesPage = pageTemplate(`{{with .Content}}<h1>Release signatures</h1>
<p class="muted">Before your releases are signed with ML-DSA as well as ECDSA, check that every verifier your consumers run still accepts
them. Submit a release's DSSE envelope and the public keys your consumers trust; the matrix shows which verifiers accept it, phase by
phase. A signature that no trusted key verifies raises an alert. Every result is a record in the evidence chain.</p>
{{if .Releases}}<table><tr><th>Release</th><th>Submitted</th><th>Matrix</th></tr>
{{range .Releases}}<tr><td><a href="releases/{{.ID}}">{{.Name}}</a></td><td class="small">{{.CreatedAt.UTC.Format "2 Jan 2006 15:04"}} by {{.CreatedBy}}</td>
<td>{{if .Alert}}<span class="b bad">alert</span>{{else if .Matrix}}<span class="b done">checked</span>{{else}}<span class="b plain">running</span>{{end}}</td></tr>{{end}}</table>{{end}}
<div class="card"><form method="post" action="releases"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<label for="rn">Release</label><input type="text" id="rn" name="name" placeholder="agent v2.1.0" required>
<label for="re">DSSE envelope (JSON)</label><textarea id="re" name="envelope" rows="6" cols="80" required></textarea>
<label for="rk">Public keys your consumers trust (PEM: ECDSA P-256 and ML-DSA-65)</label><textarea id="rk" name="keys" rows="6" cols="80" required></textarea>
<p><button>Check</button></p></form></div>{{end}}`)

var releasePage = pageTemplate(`{{with .Content}}<p><a href="../releases">← Release signatures</a></p><h1>{{.R.Name}}</h1>
{{with .R.Alert}}<div class="card err">{{sentence .}}</div>{{end}}
{{if .M}}<h2>Verifiers</h2><table><tr><th>Verifier</th><th>Verdict</th><th></th></tr>
{{range .M.Rows}}<tr><td>{{.Verifier}}</td><td>{{if .Accept}}<span class="b go">accepts</span>{{else}}<span class="b bad">refuses</span>{{end}}</td><td class="small">{{.Detail}}</td></tr>{{end}}</table>
<h2>Signatures</h2><table><tr><th>keyid</th><th>Verifies under</th></tr>
{{range .M.Signatures}}<tr><td><code>{{if .KeyID}}{{short .KeyID}}{{else}}(empty){{end}}</code></td><td>{{if .Valid}}{{.Alg}} key <code>{{short .VerifyBy}}</code>{{else}}<span class="no">no trusted key</span>{{end}}</td></tr>{{end}}</table>
{{else}}<div class="card muted">The matrix is running; reload in a moment.</div>{{end}}
{{if .Subjects}}<h2>Artifacts</h2><table><tr><th>Name</th><th>SHA-256</th></tr>{{range $n, $d := .Subjects}}<tr><td>{{$n}}</td><td><code class="small">{{$d}}</code></td></tr>{{end}}</table>{{end}}{{end}}`)

func (b *Board) releasesPage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	rs, err := b.P.DB.Releases(r.Context(), t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	pg := b.page(s, t, "Release signatures")
	pg.Content = map[string]any{"Releases": rs}
	render(w, http.StatusOK, releasesPage, pg)
}

func (b *Board) addRelease(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.formN(w, r, 512<<10)
	if !ok {
		return
	}
	f := r.PostForm
	name := strings.TrimSpace(f.Get("name"))
	if name == "" || len(name) > 200 {
		b.say(w, s, t, "Name the release.")
		return
	}
	env, err := resign.ParseEnvelope([]byte(f.Get("envelope")))
	if err != nil {
		b.say(w, s, t, "That is not a DSSE envelope: "+err.Error())
		return
	}
	if _, err := resign.ParseTrustedKeys([]byte(f.Get("keys"))); err != nil {
		b.say(w, s, t, sentence(err.Error()))
		return
	}
	subjects, err := resign.GenericSubjects(env)
	if err != nil {
		subjects = map[string]string{}
	}
	ej, _ := json.Marshal(env)
	kj, _ := json.Marshal(f.Get("keys"))
	sj, _ := json.Marshal(subjects)
	ctx := r.Context()
	id, err := b.P.DB.AddRelease(ctx, t, store.Release{Name: name, Envelope: ej, Keys: kj, Subjects: sj, CreatedBy: s.Login})
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := b.P.DB.Enqueue(ctx, t, "resign.matrix", id, map[string]string{"release": id}); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/t/"+t+"/releases/"+id, http.StatusSeeOther)
}

func (b *Board) releasePage(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	rel, err := b.P.DB.ReleaseByID(r.Context(), t, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || !uuidRe.MatchString(r.PathValue("id")) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	content := map[string]any{"R": rel}
	var subjects map[string]string
	json.Unmarshal(rel.Subjects, &subjects)
	content["Subjects"] = subjects
	if len(rel.Matrix) > 0 {
		var m resign.Matrix
		json.Unmarshal(rel.Matrix, &m)
		content["M"] = m
	}
	pg := b.page(s, t, rel.Name)
	pg.Content = content
	render(w, http.StatusOK, releasePage, pg)
}

// --- Regions ----------------------------------------------------------------

// regionGuard sends a request for a tenant of another region to that
// region's host (a browser) or refuses it with 421 (anything else), before
// any of this region's handlers sees it.
func (b *Board) regionGuard(next http.Handler) http.Handler {
	if len(b.P.Region.Hosts) < 2 {
		return next
	}
	return b.P.Region.Guard(func(r *http.Request) (region.Region, bool) {
		var rest string
		var ok bool
		if rest, ok = strings.CutPrefix(r.URL.Path, "/t/"); !ok {
			if rest, ok = strings.CutPrefix(r.URL.Path, "/sso/"); !ok {
				return "", false
			}
		}
		t, _, _ := strings.Cut(rest, "/")
		if !uuidRe.MatchString(t) {
			return "", false
		}
		reg, err := b.P.DB.Directory(r.Context(), "tenant:"+t)
		if err != nil {
			return "", false
		}
		return region.Region(reg), true
	}, next)
}

type setupToken struct {
	Installation int64 `json:"i"`
	User         int64 `json:"u"`
	Exp          int64 `json:"e"`
}

// githubSetup is the App's setup URL, where GitHub sends a person after
// they install the App. With more than one region, a new installation's
// region is chosen here, by someone GitHub says can see the installation.
func (b *Board) githubSetup(w http.ResponseWriter, r *http.Request) {
	inst, err := strconv.ParseInt(r.URL.Query().Get("installation_id"), 10, 64)
	if err != nil || inst <= 0 || len(b.P.Region.Hosts) < 2 {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if reg, err := b.P.DB.Directory(r.Context(), fmt.Sprintf("github:%d", inst)); err == nil {
		http.Redirect(w, r, b.P.Region.Hosts[region.Region(reg)]+"/login", http.StatusFound)
		return
	}
	v, _ := json.Marshal(setupToken{Installation: inst, Exp: b.now().Add(10 * time.Minute).Unix()})
	b.cookie(w, "ap_setup", b.sign(v), 10*time.Minute)
	http.Redirect(w, r, "/login", http.StatusFound)
}

var regionPage = pageTemplate(`{{with .Content}}<div class="card" style="max-width:40rem;margin:2rem auto"><h1>Where should this installation's data be kept?</h1>
<p>The App was installed on <b>{{.Account}}</b>. Choose the region where its findings, changes and evidence are stored and processed.
The choice is made once; moving later means an export and an import.</p>
<form method="post" action="/github/setup"><input type="hidden" name="token" value="{{.Token}}">
{{range .Regions}}<p><button name="region" value="{{.}}">{{if eq . "eu"}}European Union (Frankfurt){{else if eq . "us"}}United States (Virginia){{else}}{{.}}{{end}}</button></p>{{end}}</form>
<p class="muted small">GitHub sends every event of the App to one address in the United States. Events for an installation kept in the
European Union are passed on there unread and unstored.</p></div>{{end}}`)

// pendingSetup reads the setup cookie in the sign-in callback and, if the
// signed-in person can see a new installation, returns the page that asks
// for its region.
func (b *Board) pendingSetup(w http.ResponseWriter, r *http.Request, user int64, visible []int64) bool {
	c, err := r.Cookie("ap_setup")
	if err != nil {
		return false
	}
	b.cookie(w, "ap_setup", "", -time.Second)
	v, ok := b.verify(c.Value)
	var st setupToken
	if !ok || json.Unmarshal(v, &st) != nil || b.now().Unix() > st.Exp || !slices.Contains(visible, st.Installation) {
		return false
	}
	if _, err := b.P.DB.Directory(r.Context(), fmt.Sprintf("github:%d", st.Installation)); err == nil {
		return false // chosen meanwhile
	}
	st.User, st.Exp = user, b.now().Add(15*time.Minute).Unix()
	tok, _ := json.Marshal(st)
	var regions []string
	for reg := range b.P.Region.Hosts {
		if !reg.Dedicated() { // a dedicated cell has its own App; it is never offered here
			regions = append(regions, string(reg))
		}
	}
	slices.Sort(regions)
	slices.Reverse(regions) // us first
	render(w, http.StatusOK, regionPage, page{Title: "Choose a region", Content: map[string]any{
		"Token": b.sign(tok), "Regions": regions, "Account": fmt.Sprintf("installation %d", st.Installation)}})
	return true
}

func (b *Board) chooseRegion(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	v, ok := b.verify(r.PostForm.Get("token"))
	var st setupToken
	if !ok || json.Unmarshal(v, &st) != nil || st.User == 0 || b.now().Unix() > st.Exp {
		http.Error(w, "the choice expired; install or configure the App again", http.StatusForbidden)
		return
	}
	reg := region.Region(r.PostForm.Get("region"))
	host, known := b.P.Region.Hosts[reg]
	if !known || reg.Dedicated() {
		http.Error(w, "unknown region", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	key := fmt.Sprintf("github:%d", st.Installation)
	rec, err := b.P.DB.SetDirectory(ctx, key, string(reg))
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := b.P.DB.EnqueueSystem(ctx, "region.redeliver", key, regionPayload{Key: key, Region: rec, Installation: st.Installation}); err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	host = b.P.Region.Hosts[region.Region(rec)]
	render(w, http.StatusOK, errorPage, page{Title: "Region recorded", Content: template.HTML(fmt.Sprintf(
		`This installation's data is kept in region <b>%s</b>. The events GitHub sent while the choice was open are being delivered again; in a minute, <a href="%s/login">sign in there</a>.`,
		template.HTMLEscapeString(rec), template.HTMLEscapeString(host)))})
}

var directoryKeyRe = regexp.MustCompile(`^(github|gitlab|tenant):[0-9a-f-]+$`)

// directory is the internal endpoint through which another region records
// where its installations and tenants belong: a key and a region name,
// signed with the key the regions share, and nothing else.
func (b *Board) directory(w http.ResponseWriter, r *http.Request) {
	if b.P.Peers == nil || len(b.P.Peers.Key) == 0 {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(body) > 4096 || !DirectoryVerify(b.P.Peers.Key, r.Header.Get(DirectoryHeader), body, b.now()) {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	var in struct{ Key, Region string }
	if json.Unmarshal(body, &in) != nil || !directoryKeyRe.MatchString(in.Key) {
		http.Error(w, "bad record", http.StatusBadRequest)
		return
	}
	if _, known := b.P.Region.Hosts[region.Region(in.Region)]; !known {
		http.Error(w, "unknown region", http.StatusBadRequest)
		return
	}
	rec, err := b.P.DB.SetDirectory(r.Context(), in.Key, in.Region)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	if rec != in.Region {
		http.Error(w, "recorded in region "+rec, http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// otherRegion finds, for a person with no tenant here, a region where one
// of the installations they can see is kept.
func (b *Board) otherRegion(r *http.Request, visible []int64) (string, bool) {
	if len(b.P.Region.Hosts) < 2 {
		return "", false
	}
	for _, inst := range visible {
		reg, err := b.P.DB.Directory(r.Context(), fmt.Sprintf("github:%d", inst))
		if err == nil && region.Region(reg) != b.P.Region.Here {
			if host, ok := b.P.Region.Hosts[region.Region(reg)]; ok {
				return host, true
			}
		}
	}
	return "", false
}
