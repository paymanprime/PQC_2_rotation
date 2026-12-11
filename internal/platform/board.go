package platform

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/store"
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
}

type session struct {
	User    int64    `json:"u"`
	Login   string   `json:"l"`
	Tenants []string `json:"t"`
	Names   []string `json:"n"`
	CSRF    string   `json:"c"`
	Exp     int64    `json:"e"`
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
	mux.Handle("POST /github/webhook", b.P.Receiver(webhookSecrets))
	mux.HandleFunc("GET /login", b.login)
	mux.HandleFunc("GET /callback", b.callback)
	mux.HandleFunc("GET /t/{tenant}/{$}", b.queue)
	mux.HandleFunc("GET /t/{tenant}/f/{id}", b.finding)
	mux.HandleFunc("POST /t/{tenant}/c/{id}/pr", b.requestPR)
	mux.HandleFunc("POST /t/{tenant}/aws", b.connectAWS)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return headers(mux)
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
	ts, err := b.P.DB.TenantsForUser(ctx, id.UserID, id.Login, id.Installations)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	if len(ts) == 0 {
		http.Error(w, "no installation of the app is visible to your GitHub account", http.StatusForbidden)
		return
	}
	s := session{User: id.UserID, Login: id.Login, CSRF: random(), Exp: b.now().Add(b.Lifetime).Unix()}
	for _, t := range ts {
		s.Tenants, s.Names = append(s.Tenants, t.ID), append(s.Names, t.Name)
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
	return s, t, true
}

var pages = template.Must(template.New("queue").Parse(`<!doctype html><meta charset="utf-8"><title>Deadline queue</title>
<body style="font-family:sans-serif;max-width:60em;margin:2em auto">
<p>{{.Login}} &middot; {{.Name}}</p><h1>Deadline queue</h1>
<table cellpadding="4"><tr><th>Due</th><th>Status</th><th>Surface</th><th>Where</th><th>Now</th><th>Target</th></tr>
{{range .Findings}}<tr><td>{{if .Due}}{{.Due.Format "2 Jan 2006"}}{{end}}</td><td>{{.Status}}</td><td>{{.Surface}}</td>
<td><a href="f/{{.ID}}">{{.Where}}</a></td><td>{{.Current}}</td><td>{{.Target}}</td></tr>{{end}}</table></body>`))

var findingPage = template.Must(template.New("finding").Parse(`<!doctype html><meta charset="utf-8"><title>Finding</title>
<body style="font-family:sans-serif;max-width:60em;margin:2em auto"><p><a href="../">Back to the queue</a></p>
<h1>{{.F.Rule}}</h1><p>{{.Where}}: {{.F.Current}} &rarr; {{.F.Target}} ({{.F.Status}})</p>
{{with .C}}<h2>Proposed change ({{.Status}})</h2><pre>{{.Diff}}</pre>
{{if eq .Status "verified"}}<form method="post" action="../c/{{.ID}}/pr"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>Open a pull request</button></form>{{end}}
{{if .PR}}<p>Pull request #{{.PR}} is open.</p>{{end}}{{end}}</body>`))

type row struct {
	store.Finding
	Where string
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
	return l.Repo + "/" + l.File + ":" + strconv.Itoa(l.Line) + " " + l.Subject
}

func (b *Board) queue(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	fs, err := b.P.DB.Queue(r.Context(), t)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	var rows []row
	for _, f := range fs {
		rows = append(rows, row{f, where(f)})
	}
	pages.Execute(w, map[string]any{"Login": s.Login, "Name": s.Names[slices.Index(s.Tenants, t)], "Findings": rows})
}

func (b *Board) finding(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	f, err := b.P.DB.FindingByID(r.Context(), t, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	c, _ := b.P.DB.ChangeForFinding(r.Context(), t, f.ID)
	findingPage.Execute(w, map[string]any{"F": f, "Where": where(f), "C": c, "CSRF": s.CSRF})
}

func (b *Board) requestPR(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(s.CSRF)) != 1 {
		http.Error(w, "form expired; reload the page", http.StatusForbidden)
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

var roleARN = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)

// connectAWS records the role the customer will create and shows the
// trust policy to give it: our account as principal, the tenant's external
// identifier as a condition, and the AWS-managed read-only policies for
// ACM, ELB and CloudFront. A scan is queued; it fails until the role exists.
func (b *Board) connectAWS(w http.ResponseWriter, r *http.Request) {
	s, t, ok := b.tenant(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(s.CSRF)) != 1 {
		http.Error(w, "form expired; reload the page", http.StatusForbidden)
		return
	}
	arn := strings.TrimSpace(r.PostForm.Get("role_arn"))
	if !roleARN.MatchString(arn) {
		http.Error(w, "not an IAM role ARN", http.StatusBadRequest)
		return
	}
	var regions []string
	for _, x := range strings.Fields(strings.ReplaceAll(r.PostForm.Get("regions"), ",", " ")) {
		if regionName.MatchString(x) && len(regions) < 30 {
			regions = append(regions, x)
		}
	}
	if len(regions) == 0 {
		regions = []string{"us-east-1"}
	}
	c, err := b.P.DB.AddAWSConnection(r.Context(), t, arn)
	if err != nil {
		http.Error(w, "could not save the connection", http.StatusInternalServerError)
		return
	}
	b.P.DB.Enqueue(r.Context(), t, "scan.cloud", c.ID+"/initial", cloudPayload{Connection: c.ID, Regions: regions})
	policy, _ := json.MarshalIndent(TrustPolicy(b.P.Scanner, c.ExternalID), "", "  ")
	awsPage.Execute(w, map[string]any{"ARN": arn, "Policy": string(policy), "Tenant": t, "Regions": regions})
}

var awsPage = template.Must(template.New("aws").Parse(`<!doctype html><meta charset="utf-8"><title>Connect AWS</title>
<p>Create the role <code>{{.ARN}}</code> with this trust policy, and attach the AWS managed policies
<code>AWSCertificateManagerReadOnly</code>, <code>ElasticLoadBalancingReadOnly</code> and <code>CloudFrontReadOnlyAccess</code>.
The first scan of {{range $i, $r := .Regions}}{{if $i}}, {{end}}{{$r}}{{end}} runs once the role exists.</p>
<pre>{{.Policy}}</pre><p><a href="/t/{{.Tenant}}/">Back to the queue</a></p>`))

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
