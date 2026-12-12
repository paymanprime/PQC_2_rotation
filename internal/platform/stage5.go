package platform

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/gitlab"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/region"
	"github.com/paymanprime/rotation_pqc/internal/resign"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// Sealed secrets are bound to what they belong to: a GitLab token sealed
// for one connection does not open for another, or as an identity
// provider's secret.
func GitLabTokenOwner(tenant, conn string) string   { return "gitlab-token:" + tenant + ":" + conn }
func GitLabHookOwner(tenant, conn string) string    { return "gitlab-hook:" + tenant + ":" + conn }
func GitLabSigningOwner(tenant, conn string) string { return "gitlab-signing:" + tenant + ":" + conn }
func SSOSecretOwner(tenant string) string           { return "sso:" + tenant }

// GuardedHTTP is the client for hosts a customer names (a self-managed
// GitLab, an identity provider): public addresses on port 443 only,
// checked at connect time, no redirects followed, and the customer's
// private CA added to the system roots when they give one.
func GuardedHTTP(caPEM string) (*http.Client, error) {
	tr := &http.Transport{DialContext: guard.Policy{Port: 443, Check: guard.Check}.Dialer(10 * time.Second).DialContext,
		TLSHandshakeTimeout: 10 * time.Second, MaxResponseHeaderBytes: 64 << 10, ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if caPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, errors.New("the CA certificate is not PEM")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func (p *Platform) gitlabClient(tenant string, conn store.GitLabConnection) (*gitlab.Client, error) {
	if p.Seal == nil {
		return nil, errors.New("no data keys (DATA_KEYS): GitLab tokens cannot be opened")
	}
	tok, err := p.Seal.Open(GitLabTokenOwner(tenant, conn.ID), conn.TokenSealed)
	if err != nil {
		return nil, err
	}
	mk := p.GitLabHTTP
	if mk == nil {
		mk = GuardedHTTP
	}
	hc, err := mk(conn.CAPEM)
	if err != nil {
		return nil, err
	}
	kind := "private"
	if conn.Kind == "oauth" {
		kind = "bearer"
	}
	return &gitlab.Client{Base: conn.BaseURL, HTTP: hc, UserAgent: "rotation-autopilot", MaxWait: 2 * time.Minute,
		Token: func(context.Context) (string, string, error) { return string(tok), kind, nil }}, nil
}

// refused reports whether GitLab's answer will not change on retry.
func refused(err error) bool {
	return gitlab.IsStatus(err, http.StatusUnauthorized) || gitlab.IsStatus(err, http.StatusForbidden) || gitlab.IsStatus(err, http.StatusNotFound)
}

type glConnectPayload struct {
	Connection string `json:"connection"`
}

type glScanPayload struct {
	Connection string `json:"connection"`
	Project    int64  `json:"project"`
	Ref        string `json:"ref"` // a commit, or HEAD for the default branch's tip
}

// gitlabConnect checks a new connection's token, finds the projects under
// its namespace, registers the product's webhook on each (with a secret
// token only this connection holds), and queues a first scan of each.
func (p *Platform) gitlabConnect(ctx context.Context, j *store.Job) error {
	var pl glConnectPayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	conn, err := p.DB.GitLabConnectionByID(ctx, j.Tenant, pl.Connection)
	if errors.Is(err, store.ErrNotFound) || err == nil && conn.State == "removed" {
		return nil
	}
	if err != nil {
		return err
	}
	fail := func(note string) error {
		return p.DB.GitLabConnected(ctx, j.Tenant, conn.ID, "failed", note, nil, nil)
	}
	c, err := p.gitlabClient(j.Tenant, conn)
	if err != nil {
		return fail(err.Error())
	}
	exp, _, err := gitlab.TokenExpiry(ctx, c)
	if err != nil {
		if refused(err) || strings.Contains(err.Error(), "revoked") {
			return fail("GitLab refused the token: " + err.Error())
		}
		return err
	}
	ps, err := gitlab.Discover(ctx, c, conn.Namespace)
	if err != nil {
		if refused(err) || strings.Contains(err.Error(), "subgroups") {
			return fail("GitLab refused the namespace: " + err.Error())
		}
		return err
	}
	var secret []byte
	if len(conn.HookSealed) > 0 {
		if secret, err = p.Seal.Open(GitLabHookOwner(j.Tenant, conn.ID), conn.HookSealed); err != nil {
			return err
		}
	} else {
		raw := make([]byte, 32)
		rand.Read(raw)
		secret = []byte(base64.RawURLEncoding.EncodeToString(raw))
	}
	hookSealed, err := p.Seal.Seal(GitLabHookOwner(j.Tenant, conn.ID), secret)
	if err != nil {
		return err
	}
	var rows []store.GitLabProject
	hooked, note := 0, ""
	for _, gp := range ps {
		row := store.GitLabProject{ID: gp.ID, Path: gp.Path, DefaultBranch: gp.DefaultBranch, WebURL: gp.WebURL}
		if p.BaseURL != "" {
			id, err := gitlab.EnsureHook(ctx, c, strconv.FormatInt(gp.ID, 10), p.BaseURL+"/gitlab/webhook/"+conn.ID, string(secret))
			switch {
			case err == nil:
				row.HookID, hooked = id, hooked+1
			case refused(err):
				note = "; the token cannot manage webhooks on some projects (it needs the Maintainer role there), so pushes to them are not seen"
			default:
				return err
			}
		}
		rows = append(rows, row)
	}
	if p.BaseURL == "" {
		note = "; no webhooks registered (the worker has no BASE_URL)"
	}
	if err := p.DB.UpsertGitLabProjects(ctx, j.Tenant, conn.ID, rows, p.now()); err != nil {
		return err
	}
	if err := p.DB.GitLabConnected(ctx, j.Tenant, conn.ID, "connected", fmt.Sprintf("%d projects; webhooks on %d%s", len(rows), hooked, note), hookSealed, exp); err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := p.DB.Enqueue(ctx, j.Tenant, "gitlab.scan", fmt.Sprintf("%d/connect-%d", r.ID, j.ID), glScanPayload{conn.ID, r.ID, "HEAD"}); err != nil {
			return err
		}
	}
	return nil
}

// gitlabScan scans a GitLab project at a commit, through the same sandbox
// as GitHub repositories.
func (p *Platform) gitlabScan(ctx context.Context, j *store.Job) error {
	var pl glScanPayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	conn, err := p.DB.GitLabConnectionByID(ctx, j.Tenant, pl.Connection)
	if errors.Is(err, store.ErrNotFound) || err == nil && conn.State != "connected" {
		return nil
	}
	if err != nil {
		return err
	}
	proj, err := p.DB.GitLabProjectByID(ctx, j.Tenant, pl.Project)
	if errors.Is(err, store.ErrNotFound) || err == nil && (proj.Removed || proj.ConnectionID != conn.ID) {
		return nil
	}
	if err != nil {
		return err
	}
	c, err := p.gitlabClient(j.Tenant, conn)
	if err != nil {
		return err
	}
	pid := strconv.FormatInt(proj.ID, 10)
	ref := pl.Ref
	if ref == "" || ref == "HEAD" {
		var br struct {
			Commit struct {
				ID string `json:"id"`
			} `json:"commit"`
		}
		if err := c.Do(ctx, http.MethodGet, "/projects/"+pid+"/repository/branches/"+gitlab.P(proj.DefaultBranch), nil, &br); err != nil {
			if refused(err) {
				return nil // the branch or the project is gone; the next connect sees it
			}
			return err
		}
		ref = br.Commit.ID
	}
	rc, err := c.Archive(ctx, pid, ref, p.Archive+1)
	if err != nil {
		return err
	}
	archive, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		return err
	}
	if int64(len(archive)) > p.Archive {
		return fmt.Errorf("archive larger than %d bytes", p.Archive)
	}
	// Answers to the board's questions (versions) are kept per GitHub
	// repository; GitLab scans run without them.
	res, err := p.Sandbox.Scan(ctx, archive, scanjob.Input{Now: p.now(), Margin: p.Margin})
	if err != nil {
		return err
	}
	return p.recordScan(ctx, j.Tenant, scanPayload{RepoID: proj.ID, Repo: proj.Path, Ref: ref, Source: "gitlab", Connection: conn.ID, Web: proj.WebURL}, ref, res)
}

// openMR proposes a GitLab change: a commit on the product's branch, a
// merge request and a commit status carrying the verification result.
func (p *Platform) openMR(ctx context.Context, tenant string, c store.Change, b changeBlob) error {
	conn, err := p.DB.GitLabConnectionByID(ctx, tenant, b.Repo.Connection)
	if err != nil {
		return err
	}
	if conn.State != "connected" {
		return p.DB.ChangeStatus(ctx, tenant, c.ID, "blocked")
	}
	gc, err := p.gitlabClient(tenant, conn)
	if err != nil {
		return err
	}
	check := checkRun(c)
	req := gitlab.ChangeRequest{Project: strconv.FormatInt(b.Repo.RepoID, 10), Branch: c.Branch, PriorCommit: c.CommitSHA,
		Title: Title(b.Finding), Body: Body(b.Finding, c, b.Commands, b.Notes), CommitMessage: "autopilot: " + Title(b.Finding),
		Status: &gitlab.Status{Name: check.Name, State: "success", Description: check.Title}}
	if check.Conclusion == "failure" {
		req.Status.State = "failed"
	}
	if p.BaseURL != "" {
		req.Status.TargetURL = p.BaseURL + "/t/" + tenant + "/f/" + c.FindingID
	}
	if IsAgent(c.Template) {
		req.Title = AgentLabel + ": " + req.Title
		req.CommitMessage = "autopilot (" + strings.ToLower(AgentLabel) + "): " + Title(b.Finding)
	}
	for _, f := range b.Files {
		req.Files = append(req.Files, gitlab.FileChange{Path: f.Path, BeforeSHA256: f.BeforeSHA256, After: f.After})
	}
	o, err := gitlab.OpenChange(ctx, gc, req)
	switch {
	case errors.Is(err, gitlab.ErrStale):
		return p.DB.ChangeStatus(ctx, tenant, c.ID, "stale")
	case errors.Is(err, gitlab.ErrHuman), errors.Is(err, gitlab.ErrCI):
		return p.DB.ChangeStatus(ctx, tenant, c.ID, "blocked")
	case err != nil:
		return err
	}
	return p.DB.ChangeOpened(ctx, tenant, c.ID, o.CommitSHA, o.MR)
}

// GitLabWebhook receives a connection's events at /gitlab/webhook/{id}.
// The URL names the connection; the delivery must prove it knows that
// connection's secret token (or carry its signature) before anything is
// read from it.
func (p *Platform) GitLabWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	body, err := io.ReadAll(io.LimitReader(r.Body, 25<<20+1))
	if err != nil || len(body) > 25<<20 {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	id := r.PathValue("connection")
	t, err := p.DB.GitLabConnectionTenant(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	conn, err := p.DB.GitLabConnectionByID(ctx, t, id)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	hook, err := p.gitlabHook(t, conn)
	if err != nil {
		http.Error(w, "connection not ready", http.StatusServiceUnavailable)
		return
	}
	if err := hook.Verify(r.Header, body, p.now()); err != nil {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	ev, err := gitlab.ParseEvent(body)
	if err != nil {
		http.Error(w, "bad event", http.StatusBadRequest)
		return
	}
	did := gitlab.DeliveryID(r.Header)
	if did != "" {
		did = conn.ID + "/" + did
		first, err := p.DB.FirstGitLabDelivery(ctx, did)
		if err != nil {
			http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
			return
		}
		if !first {
			w.Write([]byte("duplicate\n"))
			return
		}
	}
	if err := p.OnGitLabEvent(ctx, t, conn, ev); err != nil {
		if did != "" {
			p.DB.ForgetGitLabDelivery(ctx, did) // GitLab retries; the retry is processed
		}
		if p.Log != nil {
			p.Log.Warn("gitlab event", "connection", conn.ID, "err", err)
		}
		http.Error(w, "not processed", http.StatusInternalServerError)
		return
	}
	w.Write([]byte("ok\n"))
}

func (p *Platform) gitlabHook(tenant string, conn store.GitLabConnection) (gitlab.Hook, error) {
	var h gitlab.Hook
	if p.Seal == nil || len(conn.HookSealed) == 0 {
		return h, errors.New("no webhook secret yet")
	}
	sec, err := p.Seal.Open(GitLabHookOwner(tenant, conn.ID), conn.HookSealed)
	if err != nil {
		return h, err
	}
	h.LegacyTokens = []string{string(sec)}
	if len(conn.SigningSealed) > 0 {
		st, err := p.Seal.Open(GitLabSigningOwner(tenant, conn.ID), conn.SigningSealed)
		if err != nil {
			return h, err
		}
		key, err := gitlab.SigningKey(string(st))
		if err != nil {
			return h, err
		}
		h.SigningKeys = [][]byte{key}
	}
	return h, nil
}

// OnGitLabEvent turns a verified event into jobs: a push to a project's
// default branch is scanned; a merged merge request from the product's
// branch closes its change into evidence, as a merged pull request does.
func (p *Platform) OnGitLabEvent(ctx context.Context, tenant string, conn store.GitLabConnection, ev gitlab.Event) error {
	if ev.Kind != "push" && ev.Kind != "merge_request" {
		return nil
	}
	proj, err := p.DB.GitLabProjectByID(ctx, tenant, ev.Project.ID)
	if errors.Is(err, store.ErrNotFound) || err == nil && (proj.Removed || proj.ConnectionID != conn.ID) {
		return nil // not a project this connection reaches
	}
	if err != nil {
		return err
	}
	switch ev.Kind {
	case "push":
		def := ev.Project.DefaultBranch
		if def == "" {
			def = proj.DefaultBranch
		}
		if ev.Ref != "refs/heads/"+def || ev.After == strings.Repeat("0", 40) || ev.After == "" {
			return nil
		}
		_, err := p.DB.Enqueue(ctx, tenant, "gitlab.scan", fmt.Sprintf("%d/%s", proj.ID, ev.After), glScanPayload{conn.ID, proj.ID, ev.After})
		return err
	case "merge_request":
		branch := ev.MR.SourceBranch
		if !strings.HasPrefix(branch, "autopilot/") {
			return nil
		}
		switch ev.MR.Action {
		case "merge":
			id, err := p.DB.ChangeMerged(ctx, tenant, branch)
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			_, err = p.DB.Enqueue(ctx, tenant, "evidence.close", id, evidencePayload{Change: id, Merge: ev.MR.MergeCommit, MergedAt: p.now().UTC(), PR: ev.MR.IID})
			return err
		case "close":
			if _, err := p.DB.ChangeClosed(ctx, tenant, branch); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
	}
	return nil
}

// --- Re-signing (S5.9) ----------------------------------------------------

// resignMatrix runs a submitted release through the verifier matrix and
// records the result in the evidence chain.
func (p *Platform) resignMatrix(ctx context.Context, j *store.Job) error {
	var pl struct {
		Release string `json:"release"`
	}
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	r, err := p.DB.ReleaseByID(ctx, j.Tenant, pl.Release)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(r.Matrix) > 0 {
		return nil // done by an earlier attempt
	}
	env, err := resign.ParseEnvelope(r.Envelope)
	if err != nil {
		return err
	}
	var pems string
	if err := json.Unmarshal(r.Keys, &pems); err != nil {
		return err
	}
	keys, err := resign.ParseTrustedKeys([]byte(pems))
	if err != nil {
		return err
	}
	m := resign.Check(env, keys)
	mj, _ := json.Marshal(m)
	return p.DB.SaveReleaseMatrix(ctx, j.Tenant, r.ID, mj, m.Alert, p.now())
}

// --- Regions (S5.6) -------------------------------------------------------

// Peers carries directory records to the other regions' internal
// endpoint: a key ("github:<installation>", "tenant:<id>") and a region
// name, nothing else. Requests are signed with a key the regions share.
type Peers struct {
	Key    []byte
	Here   region.Region
	Hosts  map[region.Region]string
	Client *http.Client
	Now    func() time.Time
}

// DirectoryHeader carries the signature: "t=<unix seconds>,v1=<base64 HMAC-SHA256 over t.body>".
const DirectoryHeader = "X-Autopilot-Directory"

func DirectorySign(key []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(ts + "."))
	m.Write(body)
	return "t=" + ts + ",v1=" + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// DirectoryVerify checks a signature within five minutes of now.
func DirectoryVerify(key []byte, header string, body []byte, now time.Time) bool {
	var ts string
	for _, part := range strings.Split(header, ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(part), "t="); ok {
			ts = v
		}
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(key) == 0 {
		return false
	}
	if d := now.Sub(time.Unix(sec, 0)); d > 5*time.Minute || d < -5*time.Minute {
		return false
	}
	return hmac.Equal([]byte(DirectorySign(key, ts, body)), []byte(strings.TrimSpace(header)))
}

// Announce tells every other region's directory where key belongs.
func (ps *Peers) Announce(ctx context.Context, key string, reg region.Region) error {
	body, _ := json.Marshal(map[string]string{"key": key, "region": string(reg)})
	now := time.Now
	if ps.Now != nil {
		now = ps.Now
	}
	for r, host := range ps.Hosts {
		if r == ps.Here {
			continue
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, host+"/internal/directory", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(DirectoryHeader, DirectorySign(ps.Key, strconv.FormatInt(now().Unix(), 10), body))
		resp, err := ps.Client.Do(req)
		if err != nil {
			return fmt.Errorf("directory %s: %w", r, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusConflict {
			return fmt.Errorf("directory %s: %d", r, resp.StatusCode)
		}
	}
	return nil
}

type regionPayload struct {
	Key          string `json:"key"`
	Region       string `json:"region"`
	Installation int64  `json:"installation,omitempty"`
}

// RedeliverWindow is how far back held deliveries are looked for; GitHub
// keeps three days of them.
const RedeliverWindow = 72 * time.Hour

// regionJob tells the other regions where a key belongs and, for a new
// installation, asks GitHub to deliver again the events the forwarders
// held (503) while its region was unknown.
func (p *Platform) regionJob(ctx context.Context, j *store.Job) error {
	var pl regionPayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	if p.Peers != nil && len(p.Peers.Hosts) > 1 {
		if err := p.Peers.Announce(ctx, pl.Key, region.Region(pl.Region)); err != nil {
			return err
		}
	}
	if pl.Installation == 0 || p.Broker == nil {
		return nil
	}
	c := p.Broker.AppClient()
	ds, err := ghapp.Deliveries(ctx, c, p.now().Add(-RedeliverWindow), 1000)
	if err != nil {
		return err
	}
	n := 0
	for _, d := range ghapp.FailedFor(ds, pl.Installation) {
		if err := ghapp.Redeliver(ctx, c, d.ID); err != nil {
			return err // the job retries; GitHub answers a repeated redelivery with a new attempt, which the receiver deduplicates
		}
		n++
	}
	if p.Log != nil {
		p.Log.Info("redelivered held events", "installation", pl.Installation, "region", pl.Region, "events", n)
	}
	return nil
}

// recordRegion records that an installation and its tenant are kept in
// this region, always, so that turning a second region on later does not
// leave them unknown; with other regions, it has them told.
func (p *Platform) recordRegion(ctx context.Context, tenant string, installation int64) error {
	here := string(p.Region.Here)
	if here == "" {
		here = "us"
	}
	if _, err := p.DB.SetDirectory(ctx, fmt.Sprintf("github:%d", installation), here); err != nil {
		return err
	}
	if _, err := p.DB.SetDirectory(ctx, "tenant:"+tenant, here); err != nil {
		return err
	}
	if len(p.Region.Hosts) < 2 {
		return nil
	}
	_, err := p.DB.Enqueue(ctx, tenant, "region.redeliver", "tenant:"+tenant, regionPayload{Key: "tenant:" + tenant, Region: here})
	return err
}

// Forwarder puts the region forwarder in front of the GitHub receiver
// when there is more than one region; with one, the receiver is used as
// it is.
func (p *Platform) Forwarder(local http.Handler) http.Handler {
	if len(p.Region.Hosts) < 2 {
		return local
	}
	return region.Forwarder{Deployment: p.Region, Local: local, Path: "/github/webhook", HoldUnknown: true,
		Client: &http.Client{Timeout: 10 * time.Second},
		Installation: func(_ http.Header, body []byte) (string, error) {
			var ev struct {
				Installation *struct {
					ID int64 `json:"id"`
				} `json:"installation"`
			}
			if err := json.Unmarshal(body, &ev); err != nil {
				return "", err
			}
			if ev.Installation == nil || ev.Installation.ID == 0 {
				return "", nil // an App-level event (ping): handled here
			}
			return "github:" + strconv.FormatInt(ev.Installation.ID, 10), nil
		},
		Dir: func(ctx context.Context, key string) (region.Region, error) {
			if key == "" {
				return p.Region.Here, nil
			}
			r, err := p.DB.Directory(ctx, key)
			if errors.Is(err, store.ErrNotFound) {
				return "", region.ErrUnknown
			}
			return region.Region(r), err
		}}
}
