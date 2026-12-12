package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/evidence"
	"github.com/paymanprime/rotation_pqc/internal/pki"
	"github.com/paymanprime/rotation_pqc/internal/planner"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

func caPEM(t *testing.T, curve elliptic.Curve, cn string, now time.Time) string {
	k, _ := ecdsa.GenerateKey(curve, rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func (e *env) move(tenant, id string) (store.PKIPlan, pki.Plan) {
	m, err := e.p.loadMove(context.Background(), tenant, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return m.row, *m.plan
}

// TestPKIMove runs the five-step playbook on the fixture PKI through the
// board, the worker and the fake GitHub: every step's change is a pull
// request, every gate refuses until its evidence exists, the old anchor
// goes only after W + L + S, and every step is a chained record.
func TestPKIMove(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	clk := e.clock(time.Date(2027, 5, 3, 9, 0, 0, 0, time.UTC))
	e.gh.AddRepo(7, "acme", "pki", files(t, "../pki/testdata/repo", ""))
	e.hook("installation", "d-pki", installation(7, "acme", 71, "pki"))
	e.runAll()
	ta, _ := e.db.InstallationTenant(ctx, 7)
	v, err := e.p.PKIView(ctx, ta)
	if err != nil || len(v.Graph.Issuers) < 7 || len(v.Graph.Channels) != 4 || v.Decision.Alg != "P-384" || !v.Decision.Interim {
		t.Fatalf("view: %+v %v", v.Decision, err)
	}
	var pkiFindings int
	for _, f := range e.findings(ta, "aws-private-ca") {
		pkiFindings++
		if f.Surface != "pki" {
			t.Fatalf("finding %+v", f)
		}
	}
	if pkiFindings != 2 {
		t.Fatalf("%d AWS Private CA findings", pkiFindings)
	}

	browser, _ := e.signIn(501)
	code, page := get(t, browser, e.srv.URL+"/t/"+ta+"/pki")
	if code != 200 || !strings.Contains(page, "corp-root") || !strings.Contains(page, "Start a move") {
		t.Fatalf("PKI page %d:\n%s", code, page)
	}
	csrf := reCSRF.FindStringSubmatch(page)[1]
	oldPEM, _ := os.ReadFile("../pki/testdata/repo/certs/corp-root.pem")
	old, _ := pki.Fingerprint(oldPEM)
	_, where, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/pki/start", url.Values{"csrf": {csrf}, "anchor": {old}, "l_days": {""}, "w_days": {"7"}, "s_minutes": {"5"}})
	id := strings.TrimPrefix(where[strings.Index(where, "/pki/"):], "/pki/")
	row, plan := e.move(ta, id)
	if plan.Step != pki.Create || plan.MaxLife != 90*24*time.Hour || len(plan.Channels) != 4 || len(plan.Workloads) != 3 {
		t.Fatalf("plan: step %v L %v channels %v workloads %v", plan.Step, plan.MaxLife, plan.Channels, plan.Workloads)
	}
	act := func(action string, v url.Values) (int, string) {
		v.Set("csrf", csrf)
		c, _, body := post(t, browser, e.srv.URL+"/t/"+ta+"/pki/"+id+"/"+action, v)
		return c, body
	}

	// Step 1: a P-256 CA is refused for a P-384 plan; a P-384 one is recorded.
	if c, body := act("ca", url.Values{"pem": {caPEM(t, elliptic.P256(), "Corp Root 2027 (weak)", clk.t)}}); c != 400 || !strings.Contains(body, "P-384 or stronger") {
		t.Fatalf("weak CA: %d %s", c, body)
	}
	newPEM := caPEM(t, elliptic.P384(), "Corp Root CA P-384 2027", clk.t)
	newFP, _ := pki.Fingerprint([]byte(newPEM))
	if c, body := act("ca", url.Values{"pem": {newPEM}}); c != 200 || !strings.Contains(body, "2 of 5") {
		t.Fatalf("new CA: %d %s", c, body)
	}

	// Step 2: one pull request adds the new anchor to the three channels the
	// repository holds; the gate waits for a scan that sees them.
	act("distribute", url.Values{})
	e.runAll()
	repo := e.gh.Repos["acme/pki"]
	if len(repo.PRs) != 1 || !strings.Contains(repo.PRs[0].Title, "step 2 of 5") {
		t.Fatalf("PRs: %+v", repo.PRs)
	}
	br := repo.PRs[0].Head
	for _, f := range []string{"certs/corp-root.pem", "k8s/ctb.yaml", "k8s/bundle.yaml"} {
		got := pki.AnchorsIn(e.file("acme/pki", br, f))
		if !contains(got, newFP) {
			t.Fatalf("%s on the branch: %v", f, got)
		}
	}
	if err := e.p.AdvanceMove(ctx, ta, id, "alice"); err == nil || !strings.Contains(err.Error(), "not yet observed") {
		t.Fatalf("gate 2 before the scan: %v", err)
	}
	e.merge("acme/pki", 1)
	e.push(7, 71, "acme/pki")
	e.runAll()
	_, plan = e.move(ta, id)
	if len(plan.Distributed) != 3 || plan.Step != pki.Distribute {
		t.Fatalf("after the scan: %v, step %v", plan.Distributed, plan.Step)
	}
	// The image copies a file the repository does not hold: a person says.
	var image string
	for _, c := range plan.Channels {
		if strings.Contains(c, "image:") {
			image = c
		}
	}
	act("attest", url.Values{"channel": {image}, "what": {"both"}})
	_, plan = e.move(ta, id)
	if plan.Step != pki.Prove {
		t.Fatalf("step after the last channel: %v", plan.Step)
	}

	// Step 3: acceptance counts only through the running process.
	act("accept", url.Values{"workload": {plan.Workloads[0]}, "through": {"fresh-process"}, "ok": {"yes"}, "detail": {"curl --cacert"}})
	if c, body := act("advance", url.Values{}); c != 400 || !strings.Contains(body, "running process may still hold") {
		t.Fatalf("gate 3 with a fresh process: %d %s", c, body)
	}
	for _, w := range plan.Workloads {
		act("accept", url.Values{"workload": {w}, "through": {"running-process"}, "ok": {"yes"}, "detail": {"handshake from the running service"}})
	}
	act("advance", url.Values{})
	_, plan = e.move(ta, id)
	if plan.Step != pki.Switch {
		t.Fatalf("step %v", plan.Step)
	}

	// Step 4: the cert-manager switch is a pull request; its merge is the
	// switch time, and retirement waits W + L + S from it.
	act("switch", url.Values{"repo": {"acme/pki"}, "file": {"k8s/issuers.yaml"}, "certificate": {"payments-tls"}, "issuer": {"corp-ca-2027"}})
	e.runAll()
	if len(repo.PRs) != 2 || !strings.Contains(e.file("acme/pki", repo.PRs[1].Head, "k8s/issuers.yaml"), "name: corp-ca-2027") {
		t.Fatalf("switch PR: %+v", repo.PRs)
	}
	if err := e.p.AdvanceMove(ctx, ta, id, "alice"); err == nil || !strings.Contains(err.Error(), "not yet switched") {
		t.Fatalf("gate 4 before the switch: %v", err)
	}
	e.merge("acme/pki", 2)
	_, plan = e.move(ta, id)
	if !plan.SwitchedAt.Equal(clk.t) {
		t.Fatalf("switched at %v", plan.SwitchedAt)
	}
	clk.add(90 * 24 * time.Hour)
	if err := e.p.AdvanceMove(ctx, ta, id, "alice"); err == nil || !strings.Contains(err.Error(), "may be valid until") {
		t.Fatalf("gate 4 before W + L + S: %v", err)
	}
	clk.add(7*24*time.Hour + 6*time.Minute)
	if err := e.p.AdvanceMove(ctx, ta, id, "alice"); err != nil {
		t.Fatal(err)
	}

	// Step 5: the old anchor goes from the files that hold it; the move is
	// done when a scan sees no channel carry it.
	act("retire", url.Values{})
	e.runAll()
	if len(repo.PRs) != 3 {
		t.Fatalf("retire PR: %+v", repo.PRs)
	}
	for _, f := range []string{"certs/corp-root.pem", "k8s/ctb.yaml"} {
		if got := pki.AnchorsIn(e.file("acme/pki", repo.PRs[2].Head, f)); len(got) != 1 || got[0] != newFP {
			t.Fatalf("%s after retirement: %v", f, got)
		}
	}
	if !strings.Contains(repo.PRs[2].Body, "By hand") || !strings.Contains(repo.PRs[2].Body, "trust-manager") {
		t.Fatalf("retire PR body:\n%s", repo.PRs[2].Body)
	}
	e.merge("acme/pki", 3)
	e.push(7, 71, "acme/pki")
	e.runAll()
	row, plan = e.move(ta, id)
	if plan.Step != pki.Done || len(row.PRs) != 3 {
		t.Fatalf("after retirement: step %v, PRs %+v", plan.Step, row.PRs)
	}

	// Every step is in the chain, with the acceptance records.
	recs, _ := e.db.EvidenceWhere(ctx, ta, "pki/"+id+"/", "")
	seen := map[string]int{}
	for _, r := range recs {
		parts := strings.SplitN(strings.TrimPrefix(r.Ref, "pki/"+id+"/"), "/", 2)
		seen[parts[0]]++
	}
	t.Logf("records by step: %v", seen)
	for k, n := range map[string]int{"start": 1, "create": 1, "advance": 5, "distribute": 1, "observe": 4, "accept": 4, "switch": 2, "merged": 3, "retire": 1} {
		if seen[k] != n {
			t.Errorf("%s: %d records, want %d", k, seen[k], n)
		}
	}
	code, page = get(t, browser, e.srv.URL+"/t/"+ta+"/pki/"+id)
	if code != 200 || !strings.Contains(page, "6 of 5 · done") && !strings.Contains(page, "· done") {
		t.Fatalf("plan page %d:\n%s", code, page)
	}
}

type memExports struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (m *memExports) Put(_ context.Context, k string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[string][]byte{}
	}
	m.m[k] = b
	return nil
}

func unzip(t *testing.T, z []byte, dir string) (string, [][]byte, evidence.SignedHead) {
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	var top string
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		p := filepath.Join(dir, filepath.FromSlash(f.Name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, b, 0o644)
		top = filepath.Join(dir, strings.SplitN(f.Name, "/", 2)[0])
	}
	recs, _ := os.ReadFile(filepath.Join(top, "records.jsonl"))
	var lines [][]byte
	for _, l := range bytes.Split(bytes.TrimRight(recs, "\n"), []byte("\n")) {
		lines = append(lines, l)
	}
	var sh evidence.SignedHead
	hb, _ := os.ReadFile(filepath.Join(top, "head.json"))
	json.Unmarshal(hb, &sh)
	return top, lines, sh
}

// TestEvidenceHeads signs heads through KMS (the fake, holding a real
// P-384 and a real ML-DSA-65 key), as the scheduler's one-shot run does,
// writes an export to the bucket, and serves the same export from the
// board, which has no keys: each verifies in Go and with verify.py.
func TestEvidenceHeads(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	clk := e.clock(time.Date(2027, 6, 2, 0, 10, 0, 0, time.UTC))
	ta := e.installAcme()
	e.hook("installation", "d-2", installation(8, "globex", 80, "web"))
	e.runAll()
	for i, kind := range []string{"rotation.stage", "canary.decision", "playbook.step"} {
		if _, err := e.db.AppendEvidence(ctx, ta, kind, "test/"+kind, clk.t.Add(-time.Duration(i)*time.Hour), map[string]any{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mlKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	e.aws.ECKeys["arn:aws:kms:us-east-1:111122223333:key/p384"] = ecKey
	e.aws.MLDSAKeys["arn:aws:kms:us-east-1:111122223333:key/mldsa"] = mlKey
	ec, err := awsconn.KMSCASigner(ctx, e.p.AWS, "us-east-1", "arn:aws:kms:us-east-1:111122223333:key/p384")
	if err != nil {
		t.Fatal(err)
	}
	ml, _ := awsconn.KMSCASigner(ctx, e.p.AWS, "us-east-1", "arn:aws:kms:us-east-1:111122223333:key/mldsa")
	mls := ml.(awsconn.KMSMLDSA)
	exports := &memExports{}
	e.p.Heads = &HeadSigner{P384: ec, MLDSA: mls, MLDSAPub: mls.Pub, P384Key: "arn:p384", MLDSAKey: "arn:mldsa"}
	e.p.Exports = exports

	signed, failed, err := e.p.SignDay(ctx, clk.t)
	if err != nil || failed != 0 || signed != 2 {
		t.Fatalf("sign day: %d signed, %d failed, %v", signed, failed, err)
	}
	if s, _, _ := e.p.SignDay(ctx, clk.t); s != 0 {
		t.Fatal("the same day signed twice")
	}
	tb, _ := e.db.InstallationTenant(ctx, 8)
	if hs, _ := e.db.Heads(ctx, tb, 0); len(hs) != 0 {
		t.Fatal("a tenant without records got a head")
	}
	hs, _ := e.db.Heads(ctx, ta, 0)
	if len(hs) != 1 || hs[0].Head.Seq != 4 || len(hs[0].MLDSA65) != 3309 {
		t.Fatalf("heads: %+v", hs)
	}
	kms := 0
	for _, c := range e.aws.Calls {
		if strings.HasPrefix(c, "kms:Sign arn:aws:kms:us-east-1:111122223333:key/") {
			kms++
		}
	}
	if kms != 2 {
		t.Fatalf("%d KMS signatures for one head", kms)
	}

	// An export to the bucket, under a fresh head.
	clk.add(9 * time.Hour)
	if err := e.p.RequestExport(ctx, ta, "alice"); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	if len(exports.m) != 1 {
		t.Fatalf("exports: %d", len(exports.m))
	}
	var z []byte
	for k, v := range exports.m {
		if !strings.HasPrefix(k, "exports/"+ta+"/20270602T091000Z-4") {
			t.Fatalf("key %s", k)
		}
		z = v
	}
	check := func(z []byte, wantSeq int) {
		dir := t.TempDir()
		top, lines, sh := unzip(t, z, dir)
		ecPEM, _ := os.ReadFile(filepath.Join(top, "ecdsa_p384.pem"))
		mlPEM, _ := os.ReadFile(filepath.Join(top, "ml_dsa_65.pem"))
		pe, pm, err := evidence.PublicKeys(ecPEM, mlPEM)
		if err != nil {
			t.Fatal(err)
		}
		if err := evidence.Verify(lines, sh, pe, pm); err != nil || sh.Head.Seq != wantSeq {
			t.Fatalf("export: %v (seq %d)", err, sh.Head.Seq)
		}
		if exec.Command("python3", "-I", "-c", "from cryptography.hazmat.primitives.asymmetric import mldsa").Run() == nil {
			out, err := exec.Command("python3", "-I", filepath.Join(top, "verify.py"), top).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "OK 4 records") {
				t.Fatalf("verify.py: %v\n%s", err, out)
			}
		}
		for _, f := range []string{"cbom.json", "keys.txt", "README.txt"} {
			if _, err := os.Stat(filepath.Join(top, f)); err != nil {
				t.Fatal(err)
			}
		}
	}
	check(z, 4)
	if ex, _ := e.db.Exports(ctx, ta); len(ex) != 1 || ex[0].RequestedBy != "alice" {
		t.Fatalf("export rows: %+v", ex)
	}

	// The board builds the same archive from the database, without keys.
	e.p.Heads = nil
	browser, _ := e.signIn(501)
	code, page := get(t, browser, e.srv.URL+"/t/"+ta+"/evidence")
	if code != 200 || !strings.Contains(page, "ML-DSA-65") || !strings.Contains(page, "export.zip?at=") {
		t.Fatalf("evidence page %d:\n%s", code, page)
	}
	r, err := browser.Get(e.srv.URL + "/t/" + ta + "/evidence/export.zip")
	if err != nil || r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("download: %v %v", r, err)
	}
	dz, _ := io.ReadAll(r.Body)
	r.Body.Close()
	check(dz, 4)
	if code, _ := get(t, browser, e.srv.URL+"/t/"+tb+"/evidence/export.zip"); code != 404 {
		t.Fatalf("another tenant's export: %d", code)
	}
}

// caddyModel answers the planner's prompt for the Caddyfile finding: it
// puts groups first on the curves line. It fails the test if it ever sees
// the secret the file holds.
type caddyModel struct {
	t      *testing.T
	name   string
	groups string
	calls  int
}

func (m *caddyModel) Name() string { return m.name }
func (m *caddyModel) Complete(_ context.Context, r planner.Request) (planner.Response, error) {
	m.calls++
	if strings.Contains(r.User, "AKIAABCDEFGHIJKLMNOP") {
		m.t.Error("the secret reached the model")
	}
	i := strings.Index(r.User, "File Caddyfile:\n")
	content := strings.TrimSuffix(r.User[i+len("File Caddyfile:\n"):], "\n")
	after := strings.Replace(content, "curves x25519 secp256r1", "curves "+m.groups+" x25519 secp256r1", 1)
	return planner.Response{Text: "```diff\n" + verify.Unified("Caddyfile", content, after) + "```", InputTokens: 300, OutputTokens: 60}, nil
}

// TestPlanner runs the planner in the worker: off until turned on; a wrong
// answer caught by the re-scan; a right one offered as a change, opened as
// a pull request labelled as an agent's, merged, and closed into the
// chain; and the templates-only fallback.
func TestPlanner(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.clock(time.Date(2027, 5, 10, 9, 0, 0, 0, time.UTC))
	caddy := "# deploy key AKIAABCDEFGHIJKLMNOP\n\n\n\n\nexample.com {\n\ttls {\n\t\tcurves x25519 secp256r1\n\t}\n}\n"
	e.gh.AddRepo(7, "acme", "web", map[string]string{"Caddyfile": caddy})
	e.hook("installation", "d-web", installation(7, "acme", 72, "web"))
	e.runAll()
	ta, _ := e.db.InstallationTenant(ctx, 7)
	fs := e.findings(ta, "caddy-tls")
	if len(fs) != 1 {
		t.Fatalf("caddy findings: %d", len(fs))
	}
	f := fs[0]
	if err := e.p.RequestPlan(ctx, ta, f.ID, "alice"); err != ErrPlannerOff {
		t.Fatalf("planner off: %v", err)
	}
	browser, _ := e.signIn(501)
	_, page := get(t, browser, e.srv.URL+"/t/"+ta+"/f/"+f.ID)
	if !strings.Contains(page, "The planner is off") {
		t.Fatalf("finding page:\n%s", page)
	}
	csrf := reCSRF.FindStringSubmatch(page)[1]
	if c, _, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/planner", url.Values{"csrf": {csrf}, "enabled": {"on"}}); c != 400 {
		t.Fatalf("enabled without consent: %d", c)
	}
	post(t, browser, e.srv.URL+"/t/"+ta+"/planner", url.Values{"csrf": {csrf}, "enabled": {"on"}, "consent": {"yes"}})
	if s, _ := e.db.Planner(ctx, ta); !s.Enabled || s.ChangedBy != "alice" {
		t.Fatalf("setting %+v", s)
	}

	// A model that writes the pre-standard name: the re-scan still sees no
	// hybrid group, so nothing is offered.
	wrong := &caddyModel{t: t, name: "provider-a", groups: "kyber768"}
	e.p.Planner = &Gateways{Providers: []planner.Provider{wrong}}
	_, page = get(t, browser, e.srv.URL+"/t/"+ta+"/f/"+f.ID)
	if c, _, _ := post(t, browser, e.srv.URL+"/t/"+ta+"/f/"+f.ID+"/plan", url.Values{"csrf": {csrf}}); c != 202 {
		t.Fatalf("ask: %d", c)
	}
	e.runAll()
	if c, _ := e.db.ChangeForFinding(ctx, ta, f.ID); c != nil {
		t.Fatalf("a failing answer became a change: %+v", c)
	}
	_, page = get(t, browser, e.srv.URL+"/t/"+ta+"/f/"+f.ID)
	if !strings.Contains(page, "R re-scan clears the finding, adds none failed: finding still reported") {
		t.Fatalf("finding page after the wrong answer:\n%s", page)
	}

	// The right answer.
	right := &caddyModel{t: t, name: "provider-b", groups: "x25519mlkem768"}
	e.p.Planner = &Gateways{Providers: []planner.Provider{right}}
	e.clock(time.Date(2027, 5, 10, 10, 0, 0, 0, time.UTC))
	if err := e.p.RequestPlan(ctx, ta, f.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	c, _ := e.db.ChangeForFinding(ctx, ta, f.ID)
	if c == nil || c.Status != "verified" || !IsAgent(c.Template) || !strings.Contains(c.Diff, "+\t\tcurves x25519mlkem768") {
		t.Fatalf("agent change: %+v", c)
	}
	if err := e.p.RequestPR(ctx, ta, c.ID); err != nil {
		t.Fatal(err)
	}
	e.runAll()
	repo := e.gh.Repos["acme/web"]
	pr := repo.PRs[0]
	if !strings.HasPrefix(pr.Title, AgentLabel+": ") || len(pr.Labels) != 1 || pr.Labels[0] != AgentLabel ||
		!strings.Contains(pr.Body, "Written by an agent (provider-b, prompt plan-change@") {
		t.Fatalf("pull request: %+v", pr)
	}
	if got := e.file("acme/web", pr.Head, "Caddyfile"); !strings.Contains(got, "AKIAABCDEFGHIJKLMNOP") || !strings.Contains(got, "curves x25519mlkem768 x25519 secp256r1") {
		t.Fatalf("the change lost the file's other lines:\n%s", got)
	}
	e.merge("acme/web", 1)
	if _, err := e.db.EvidenceByRef(ctx, ta, "change/"+c.ID); err != nil {
		t.Fatalf("change.closed: %v", err)
	}
	outs, _ := e.db.EvidenceWhere(ctx, ta, "", "planner.plan")
	if len(outs) != 2 || parseOutcome(outs[0]).Pass || !parseOutcome(outs[1]).Pass || parseOutcome(outs[1]).Change != c.ID {
		t.Fatalf("planner records: %d", len(outs))
	}
	calls, _ := e.db.PlannerCalls(ctx, ta, time.Time{})
	if len(calls) != 2 || calls[0].Redactions == 0 {
		t.Fatalf("calls %+v", calls)
	}
	_, page = get(t, browser, e.srv.URL+"/t/"+ta+"/evidence")
	if !strings.Contains(page, "2, of which 1 passed every check") || !strings.Contains(page, "1 offered, 1 opened as pull requests, 1 merged") {
		t.Fatalf("evidence page:\n%s", page)
	}

	// Templates only: both providers refused most recent calls.
	var refused []store.PlannerCall
	for i := 0; i < 12; i++ {
		refused = append(refused, store.PlannerCall{At: e.p.now(), Provider: "provider-a", Prompt: "x", Refused: true},
			store.PlannerCall{At: e.p.now(), Provider: "provider-b", Prompt: "x", Refused: true})
	}
	e.db.AddPlannerCalls(ctx, ta, refused)
	e.p.Planner = &Gateways{Providers: []planner.Provider{wrong, right}}
	before := wrong.calls + right.calls
	e.p.DB.Enqueue(ctx, ta, "planner.plan", f.ID+"/fallback", planPayload{f.ID, "alice"})
	e.runAll()
	outs, _ = e.db.EvidenceWhere(ctx, ta, "", "planner.plan")
	if wrong.calls+right.calls != before || !strings.Contains(parseOutcome(outs[len(outs)-1]).Note, "templates only") {
		t.Fatalf("fallback: %d calls, note %q", wrong.calls+right.calls-before, parseOutcome(outs[len(outs)-1]).Note)
	}
}

func TestImageSources(t *testing.T) {
	for _, c := range []struct {
		df, src string
		want    []string
	}{
		{"svc/Dockerfile", "certs/ca.pem", []string{"svc/certs/ca.pem", "certs/ca.pem"}},
		{"Dockerfile", "./ca.pem", []string{"ca.pem"}},
		{"svc/Dockerfile", "../../etc/passwd", nil},
		{"svc/Dockerfile", "/etc/ssl/ca.pem", []string{"svc/etc/ssl/ca.pem", "etc/ssl/ca.pem"}},
		{"svc/Dockerfile", "certs/*.pem", nil},
	} {
		if got := imageSources(c.df, c.src); strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s %s: %v, want %v", c.df, c.src, got, c.want)
		}
	}
}
