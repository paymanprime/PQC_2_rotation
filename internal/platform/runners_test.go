package platform

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/fakeaws"
	"github.com/paymanprime/rotation_pqc/internal/pgtest"
	"github.com/paymanprime/rotation_pqc/internal/runner"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// TestRunnerControlOnPostgres runs the runner endpoint as production does:
// the CA key is an ML-DSA-65 key in (fake) KMS, the CA certificate is made
// once and stored, tokens, runners and jobs live in PostgreSQL under
// row-level security, and a real runner enrols, works and is revoked.
func TestRunnerControlOnPostgres(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	db := &store.DB{SQL: pg.App}
	p := &Platform{DB: db}
	a, _ := db.RegisterInstallation(ctx, 1, "acme", 10)
	b, _ := db.RegisterInstallation(ctx, 2, "globex", 20)

	fa := fakeaws.New()
	t.Cleanup(fa.Close)
	caKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	fa.MLDSAKeys["alias/runner-ca"] = caKey
	aws := &awsconn.Client{Creds: awsconn.Credentials{AccessKeyID: "ASIACONTROL", SecretAccessKey: "x"}, HTTP: fa.Client(),
		Endpoint: func(string, string) string { return fa.URL }}
	signer, err := awsconn.KMSCASigner(ctx, aws, "us-east-1", "alias/runner-ca")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := signer.(awsconn.KMSMLDSA); !ok {
		t.Fatalf("signer %T", signer)
	}
	ca, err := RunnerCA(ctx, db, signer, "alias/runner-ca", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if again, err := RunnerCA(ctx, db, signer, "alias/runner-ca", time.Now()); err != nil || !again.Equal(ca) {
		t.Fatalf("a second task made another CA: %v", err)
	}
	if ca.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("CA signature %v", ca.SignatureAlgorithm)
	}
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if _, err := RunnerCA(ctx, db, other, "alias/other", time.Now()); err == nil {
		t.Fatal("a stored CA was accepted for another key")
	}

	ctl := &runner.Control{CA: ca, CAKey: signer, Store: RunnerStore{DB: db, Lease: time.Minute}, Lifetime: 30 * 24 * time.Hour, Poll: 50 * time.Millisecond}
	srvKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	srvCert, err := ctl.ServerCertificate(srvKey, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(ctl.Handler())
	srv.TLS = ctl.ServerTLS(srvCert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	tok, exp, err := db.NewEnrolmentToken(ctx, a, 24*time.Hour)
	if err != nil || !strings.HasPrefix(tok, "apr_") || time.Until(exp) < 23*time.Hour {
		t.Fatalf("token: %v %v", exp, err)
	}
	cfg, err := runner.Enrol(ctx, srv.URL, tok, roots)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Enrol(ctx, srv.URL, tok, roots); err == nil {
		t.Fatal("token redeemed twice")
	}
	leaf := cfg.Certificates[0].Leaf
	if leaf.Subject.OrganizationalUnit[0] != a || leaf.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("runner certificate: %v %v", leaf.Subject, leaf.SignatureAlgorithm)
	}
	if fa.Calls[len(fa.Calls)-1] != "kms:Sign alias/runner-ca" {
		t.Fatalf("not signed by KMS: %v", fa.Calls)
	}

	dir := t.TempDir()
	logPath := dir + "/access.log"
	os.WriteFile(logPath, []byte("2027-04-01T10:00:00+00:00 10.0.0.1 TLSv1.3 X25519MLKEM768 \"Mozilla/5.0 Chrome/140\" 200\n"), 0o600)
	r := &runner.Runner{Control: srv.URL, TLS: cfg, Wait: 1, Allow: runner.Allow{Logs: []string{logPath}},
		Resolve: func(string) ([]netip.Addr, error) { return nil, os.ErrNotExist }, Dialer: &net.Dialer{}}
	if err := r.SayHello(ctx, "1.5.0-test"); err != nil {
		t.Fatal(err)
	}
	rs, _ := db.Runners(ctx, a)
	if len(rs) != 1 || rs[0].Version != "1.5.0-test" || !strings.Contains(string(rs[0].Allow), "access.log") || rs[0].LastSeen == nil {
		t.Fatalf("runners: %+v", rs)
	}
	if rb, _ := db.Runners(ctx, b); len(rb) != 0 {
		t.Fatal("globex sees acme's runner")
	}

	format := `$time_iso8601 $remote_addr $ssl_protocol $ssl_curve "$http_user_agent" $status`
	j1, _ := p.RunnerJob(ctx, a, "w1/canary", runner.Job{Kind: "nginx-access", Path: logPath, Format: format})
	again, _ := p.RunnerJob(ctx, a, "w1/canary", runner.Job{Kind: "nginx-access", Path: logPath, Format: format})
	jb, _ := p.RunnerJob(ctx, b, "g1", runner.Job{Kind: "nginx-access", Path: logPath, Format: format})
	jp, _ := p.RunnerJob(ctx, a, "pinned", runner.Job{Kind: "nginx-access", Path: logPath, Format: format, Runner: "runner-elsewhere"})
	if again != j1 {
		t.Fatal("the same key queued a second job")
	}
	for i := 0; i < 3; i++ {
		if ran, err := r.Once(ctx); err != nil || !ran {
			break
		}
	}
	res, done, err := p.RunnerResult(ctx, a, j1)
	if err != nil || !done || res.Tally == nil || res.Tally.Groups["browsers"]["X25519MLKEM768"] != 1 {
		t.Fatalf("result: %+v %v %v", res, done, err)
	}
	if _, done, _ := p.RunnerResult(ctx, b, jb); done {
		t.Fatal("acme's runner ran globex's job")
	}
	if _, done, _ := p.RunnerResult(ctx, a, jp); done {
		t.Fatal("a job pinned to another runner was run")
	}
	if _, _, err := p.RunnerResult(ctx, b, j1); err != store.ErrNotFound {
		t.Fatal("globex read acme's result")
	}
	// A result for another tenant's job is refused.
	fake, _ := json.Marshal(runner.Result{JobID: "1"})
	if ok, _ := (RunnerStore{DB: db}).Complete(ctx, a, leaf.Subject.CommonName, runner.Result{JobID: itoa64(jb)}); ok {
		t.Fatalf("completed globex's job: %s", fake)
	}

	// Renewal replaces the certificate; the old one stops working.
	next, err := runner.Renew(ctx, srv.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&runner.Runner{Control: srv.URL, TLS: cfg, Wait: 1}).Once(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("replaced certificate: %v", err)
	}
	// Revoked on the board: the next poll and any renewal are refused.
	if err := db.RevokeRunner(ctx, a, leaf.Subject.CommonName, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := (&runner.Runner{Control: srv.URL, TLS: next, Wait: 1}).Once(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("revoked runner polled: %v", err)
	}
	if _, err := runner.Renew(ctx, srv.URL, next); err == nil {
		t.Fatal("revoked runner renewed")
	}
	if err := db.RevokeRunner(ctx, b, leaf.Subject.CommonName, time.Now()); err != store.ErrNotFound {
		t.Fatal("globex revoked acme's runner")
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// TestBoardRunners: a member creates an enrolment token on the board, it
// is shown once and redeems for that tenant; the runner shows up; revoking
// it there works; the CA certificate is public.
func TestBoardRunners(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.gh.UserInsts[501] = []int64{7, 8}
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	e.hook("installation", "d-2", installation(8, "globex", 80, "web"))
	ta, _ := e.db.InstallationTenant(ctx, 7)
	tb, _ := e.db.InstallationTenant(ctx, 8)
	browser, resp := e.signIn(501)
	resp.Body.Close()
	code, page := get(t, browser, e.srv.URL+"/t/"+ta+"/runners")
	if code != 200 || !strings.Contains(page, "No runner enrolled") {
		t.Fatalf("runners page: %d\n%s", code, page)
	}
	csrf := reCSRF.FindStringSubmatch(page)[1]
	code, _, page = post(t, browser, e.srv.URL+"/t/"+ta+"/runners/token", url.Values{"csrf": {csrf}})
	m := regexp.MustCompile(`apr_[0-9a-f]{64}`).FindString(page)
	if code != 200 || m == "" || !strings.Contains(page, "helm install autopilot-runner") {
		t.Fatalf("token page: %d\n%s", code, page)
	}
	h := sha256.Sum256([]byte(m))
	if got, err := e.db.RedeemEnrolment(ctx, h[:]); err != nil || got != ta {
		t.Fatalf("redeem: %s %v", got, err)
	}
	e.db.RunnerEnrolled(ctx, ta, "runner-abc", "123", time.Now().Add(30*24*time.Hour))
	_, page = get(t, browser, e.srv.URL+"/t/"+ta+"/runners")
	if !strings.Contains(page, "runner-abc") {
		t.Fatal("runner not listed")
	}
	if _, page := get(t, browser, e.srv.URL+"/t/"+tb+"/runners"); strings.Contains(page, "runner-abc") {
		t.Fatal("globex sees acme's runner")
	}
	if code, _, _ := post(t, browser, e.srv.URL+"/t/"+tb+"/runners/runner-abc/revoke", url.Values{"csrf": {csrf}}); code != 404 {
		t.Fatalf("revoked through another tenant: %d", code)
	}
	if code, _, page := post(t, browser, e.srv.URL+"/t/"+ta+"/runners/runner-abc/revoke", url.Values{"csrf": {csrf}}); code != 200 || !strings.Contains(page, "revoked") {
		t.Fatalf("revoke: %d", code)
	}
	if ok, _ := e.db.RunnerCurrent(ctx, ta, "runner-abc", "123"); ok {
		t.Fatal("revoked runner still current")
	}
	if code, _ := get(t, http.DefaultClient, e.srv.URL+"/runner-ca.pem"); code != 404 {
		t.Fatalf("CA before it exists: %d", code)
	}
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ca, _ := RunnerCA(ctx, e.db, key, "alias/x", time.Now())
	if code, body := get(t, http.DefaultClient, e.srv.URL+"/runner-ca.pem"); code != 200 || !strings.Contains(body, "BEGIN CERTIFICATE") || ca == nil {
		t.Fatalf("CA: %d", code)
	}
}
