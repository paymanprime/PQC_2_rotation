package platform

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/pki"
	"github.com/paymanprime/rotation_pqc/internal/planner"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// TestBoardSnapshotsStage4 writes the Stage 4 pages as HTML for the
// screenshots in docs/stage4.md: the PKI page, a move in step 3 with one
// relying party still to prove, and the Evidence page with signed heads
// and the planner's counts.
func TestBoardSnapshotsStage4(t *testing.T) {
	dir := os.Getenv("BOARD_SNAPSHOT_DIR")
	if dir == "" {
		t.Skip("BOARD_SNAPSHOT_DIR not set")
	}
	e := setup(t)
	ctx := context.Background()
	clk := e.clock(time.Date(2027, 5, 18, 9, 0, 0, 0, time.UTC))
	e.gh.AddRepo(7, "acme", "pki", files(t, "../pki/testdata/repo", ""))
	e.gh.AddRepo(7, "acme", "web", map[string]string{"Caddyfile": "example.com {\n\ttls {\n\t\tcurves x25519 secp256r1\n\t}\n}\n"})
	e.hook("installation", "d-pki", map[string]any{"action": "created", "installation": map[string]any{"id": 7, "account": map[string]any{"id": 70, "login": "acme"}},
		"repositories": []map[string]any{{"id": 71, "name": "pki", "full_name": "acme/pki"}, {"id": 72, "name": "web", "full_name": "acme/web"}}})
	e.runAll()
	ta, _ := e.db.InstallationTenant(ctx, 7)
	browser, resp := e.signIn(501)
	resp.Body.Close()
	save := func(name, path string) {
		_, page := get(t, browser, e.srv.URL+path)
		os.WriteFile(filepath.Join(dir, name+".html"), []byte(page), 0o644)
	}
	v, _ := e.p.PKIView(ctx, ta)
	for _, w := range v.Graph.Workloads {
		if strings.Contains(w.ID, "svc-node") {
			e.db.SetReadiness(ctx, ta, storeReadiness(w.ID, true, "fresh-process", "node 22.23 (OpenSSL 3.5.9) against the ML-DSA-44 test server", clk.t))
		}
		if strings.Contains(w.ID, "svc-java") {
			e.db.SetReadiness(ctx, ta, storeReadiness(w.ID, false, "lab", "Java 21: handshake_failure", clk.t))
		}
	}
	oldPEM, _ := os.ReadFile("../pki/testdata/repo/certs/corp-root.pem")
	old, _ := pki.Fingerprint(oldPEM)
	id, err := e.p.StartMove(ctx, ta, old, 0, 0, 0, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.p.RecordNewCA(ctx, ta, id, caPEM(t, elliptic.P384(), "Corp Root CA P-384 2027", clk.t), "alice"); err != nil {
		t.Fatal(err)
	}
	e.p.RequestStep(ctx, ta, pkiStepPayload{Plan: id, Action: "distribute", By: "alice"})
	e.runAll()
	clk.add(26 * time.Hour)
	e.merge("acme/pki", 1)
	e.push(7, 71, "acme/pki")
	e.runAll()
	_, plan := e.move(ta, id)
	for _, c := range plan.Channels {
		if strings.Contains(c, "image:") {
			e.p.AttestChannel(ctx, ta, id, c, "both", "bob")
		}
	}
	clk.add(3 * time.Hour)
	for i, w := range plan.Workloads {
		if i == 0 {
			e.p.RecordAcceptance(ctx, ta, id, w, "fresh-process", true, "openssl s_client -verify_return_error", "bob")
			continue
		}
		e.p.RecordAcceptance(ctx, ta, id, w, "running-process", true, "handshakes from the running service in its own log", "bob")
	}
	save("s4-pki", "/t/"+ta+"/pki")
	save("s4-move", "/t/"+ta+"/pki/"+id)

	// The planner, once wrong and once right, and two signed heads.
	e.db.SetPlanner(ctx, ta, true, "alice", clk.t, nil)
	f := e.findings(ta, "caddy-tls")[0]
	e.p.Planner = &Gateways{Providers: []planner.Provider{&caddyModel{t: t, name: "provider-a", groups: "kyber768"}}}
	e.p.RequestPlan(ctx, ta, f.ID, "alice")
	e.runAll()
	clk.add(time.Hour)
	e.p.Planner = &Gateways{Providers: []planner.Provider{&caddyModel{t: t, name: "provider-b", groups: "x25519mlkem768"}}}
	e.p.RequestPlan(ctx, ta, f.ID, "alice")
	e.runAll()
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mlKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	e.aws.ECKeys["p384"], e.aws.MLDSAKeys["mldsa"] = ecKey, mlKey
	ec, _ := awsconn.KMSCASigner(ctx, e.p.AWS, "us-east-1", "p384")
	ml, _ := awsconn.KMSCASigner(ctx, e.p.AWS, "us-east-1", "mldsa")
	e.p.Heads = &HeadSigner{P384: ec, MLDSA: ml.(awsconn.KMSMLDSA), MLDSAPub: ml.(awsconn.KMSMLDSA).Pub, P384Key: "arn:aws:kms:us-east-1:111122223333:key/p384", MLDSAKey: "arn:aws:kms:us-east-1:111122223333:key/mldsa"}
	e.clock(time.Date(2027, 5, 20, 0, 10, 0, 0, time.UTC))
	e.p.SignDay(ctx, e.p.now())
	e.clock(time.Date(2027, 5, 21, 0, 10, 0, 0, time.UTC))
	e.p.SignDay(ctx, e.p.now())
	save("s4-evidence", "/t/"+ta+"/evidence")
}

func storeReadiness(w string, ok bool, through, detail string, at time.Time) store.Readiness {
	return store.Readiness{Workload: w, OK: ok, Through: through, Detail: detail, SetBy: "bob", SetAt: at}
}
