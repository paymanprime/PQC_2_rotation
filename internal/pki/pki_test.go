package pki

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/yamlite"
)

func TestCollect(t *testing.T) {
	g := Collect("testdata/repo")
	byID := map[string]Issuer{}
	for _, is := range g.Issuers {
		byID[is.ID] = is
		t.Logf("issuer %-62s %-14s %-9s root=%-5v max %v", is.ID, is.Kind, is.KeyAlg, is.Root, is.MaxLife)
	}
	for _, c := range g.Channels {
		t.Logf("channel %-34s %-20s anchors %d sources %v target %q", c.ID, c.Kind, len(c.Anchors), c.Sources, c.Target)
	}
	for _, w := range g.Workloads {
		t.Logf("workload %-20s %-7s ML-DSA %-7s %s", w.ID, w.Runtime, w.MLDSA, w.Basis)
	}
	check := func(id, alg string, root bool) {
		if is, ok := byID[id]; !ok || is.KeyAlg != alg || is.Root != root {
			t.Errorf("%s: %+v", id, is)
		}
	}
	check("aws_acmpca_certificate_authority.root", "P-384", true)
	check("aws_acmpca_certificate_authority.issuing", "P-256", false)
	check("vault_pki_secret_backend_root_cert.mesh", "P-256", true)
	check("cert-manager:Certificate/corp-root", "P-256", false)
	if byID["vault_pki_secret_backend_role.svc"].MaxLife != 2160*time.Hour || byID["cert-manager:ClusterIssuer/corp-ca"].MaxLife != 2160*time.Hour ||
		byID["step-ca:step/ca.json"].MaxLife != 720*time.Hour {
		t.Error("lifetimes")
	}
	if len(g.Anchors) != 2 || g.Anchors[0].KeyAlg != "P-256" || !g.Anchors[0].Self {
		t.Errorf("anchors %+v", g.Anchors)
	}
	kinds := map[string]int{}
	for _, c := range g.Channels {
		kinds[c.Kind]++
	}
	if kinds["trust-manager"] != 1 || kinds["cluster-trust-bundle"] != 1 || kinds["image"] != 1 || kinds["pem-bundle"] != 1 {
		t.Errorf("channels %v", kinds)
	}
	d := Choose(g)
	t.Logf("decision: %s interim=%v: %s; blockers %v", d.Alg, d.Interim, d.Reason, d.Blockers)
	if d.Alg != "P-384" || !d.Interim || len(d.Blockers) != 3 {
		t.Fatalf("%+v", d)
	}
	if Choose(Graph{Workloads: []Workload{{ID: "a", Runtime: "go1.27", MLDSA: "yes"}}}).Alg != "ML-DSA-65" {
		t.Fatal("all-capable graph should get ML-DSA")
	}
}

func TestEdits(t *testing.T) {
	old, _ := os.ReadFile("testdata/repo/certs/corp-root.pem")
	newPEM := []byte(testNewRoot)
	oldF, _ := Fingerprint(old)
	newF, _ := Fingerprint(newPEM)

	both := MergeBundle(old, newPEM)
	if again := MergeBundle(both, newPEM); string(again) != string(both) || len(blocks(both)) != 2 {
		t.Fatal("merge not idempotent")
	}
	if left, err := RemoveFromBundle(both, oldF); err != nil || len(blocks(left)) != 1 {
		t.Fatal(err)
	}
	if _, err := RemoveFromBundle(old, oldF); err == nil {
		t.Fatal("removed the last anchor")
	}

	ctb, _ := os.ReadFile("testdata/repo/k8s/ctb.yaml")
	out, err := AddToClusterTrustBundle(string(ctb), newPEM)
	if err != nil {
		t.Fatal(err)
	}
	var g Graph
	ids := anchors(&g, "ctb.yaml", out)
	if len(ids) != 2 || ids[0] != oldF || ids[1] != newF || !strings.HasSuffix(out, "\n") {
		t.Fatalf("ClusterTrustBundle after edit: %v\n%s", ids, out)
	}

	bundle, _ := os.ReadFile("testdata/repo/k8s/bundle.yaml")
	nb, err := AddBundleSource(string(bundle), newPEM)
	if err != nil {
		t.Fatal(err)
	}
	doc := yamlite.Parse(nb)[0]
	if n := len(doc.Get("spec", "sources").Items()); n != 3 || doc.Str("spec", "target", "configMap", "key") != "bundle.pem" {
		t.Fatalf("Bundle after edit has %d sources:\n%s", n, nb)
	}
	if ids := anchors(&Graph{}, "b", nb); len(ids) != 1 || ids[0] != newF {
		t.Fatal("inLine source does not parse")
	}

	// Step 5 on the ClusterTrustBundle: the old anchor's lines go, the
	// new one stays, and the last anchor cannot go.
	ret, err := RemoveFromText(out, oldF)
	if err != nil {
		t.Fatal(err)
	}
	if ids := AnchorsIn(ret); len(ids) != 1 || ids[0] != newF || len(yamlite.Parse(ret)) != 1 {
		t.Fatalf("after removal: %v\n%s", ids, ret)
	}
	yamlOnly := func(s string) string {
		var keep []string
		for _, l := range strings.Split(s, "\n") {
			if t := strings.TrimSpace(l); t == "" || strings.Contains(t, "CERTIFICATE-----") || !strings.Contains(t, ":") {
				continue // PEM, or blank
			}
			keep = append(keep, l)
		}
		return strings.Join(keep, "\n")
	}
	if yamlOnly(string(ctb)) != yamlOnly(ret) || strings.Count(ret, "BEGIN CERTIFICATE") != 1 {
		t.Fatalf("removal changed other lines:\n%s", ret)
	}
	if _, err := RemoveFromText(ret, newF); err == nil {
		t.Fatal("removed the last anchor from the ClusterTrustBundle")
	}
	if _, err := RemoveFromText(ret, oldF); err == nil {
		t.Fatal("removed an anchor that is not there")
	}

	iss, _ := os.ReadFile("testdata/repo/k8s/issuers.yaml")
	sw, err := SwitchCertManagerIssuer(string(iss), "payments-tls", "corp-ca-2027")
	if err != nil || !strings.Contains(sw, "name: corp-ca-2027") || strings.Count(sw, "corp-ca-2027") != 1 {
		t.Fatalf("%v\n%s", err, sw)
	}
}

func TestRuntimeSupport(t *testing.T) {
	for _, c := range []struct{ rt, want string }{
		{"go1.24", "no"}, {"go1.24.7", "no"}, {"go1.27", "unknown"}, {"go1.27.4", "unknown"}, {"go1.x", "unknown"},
		{"java21", "no"}, {"java25", "unknown"}, {"node20", "no"}, {"node22", "unknown"}, {"python3", "unknown"},
	} {
		if got, basis := runtimeSupport(c.rt); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.rt, got, basis, c.want)
		}
	}
}

func TestGates(t *testing.T) {
	t0 := time.Date(2027, 5, 17, 9, 0, 0, 0, time.UTC)
	p := NewPlan("old", Decision{Alg: "P-384", Interim: true}, []string{"bundle", "image"}, []string{"payments", "ledger"},
		90*24*time.Hour, 7*24*time.Hour, 5*time.Minute)
	if err := p.Advance(t0); err == nil {
		t.Fatal("left step 1 without a new CA")
	}
	p.New = "new"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(p.Advance(t0))
	if err := p.RecordSwitch(t0); err == nil {
		t.Fatal("switched issuance in step 2")
	}
	p.Distributed["bundle"] = t0.Add(time.Hour)
	if err := p.Advance(t0.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "image") {
		t.Fatalf("gate 2: %v", err)
	}
	p.Distributed["image"] = t0.Add(26 * time.Hour)
	must(p.Advance(t0.Add(26 * time.Hour)))
	p.Accepted["payments"] = Acceptance{At: t0.Add(27 * time.Hour), Through: "fresh-process", OK: true}
	p.Accepted["ledger"] = Acceptance{At: t0.Add(2 * time.Hour), Through: "running-process", OK: true}
	err := p.Advance(t0.Add(28 * time.Hour))
	t.Logf("gate 3 refuses: %v", err)
	if err == nil || !strings.Contains(err.Error(), "running process may still hold") || !strings.Contains(err.Error(), "tested before the last distribution") {
		t.Fatal("gate 3 should refuse both")
	}
	p.Accepted["payments"] = Acceptance{At: t0.Add(30 * time.Hour), Through: "running-process", OK: true}
	p.Accepted["ledger"] = Acceptance{At: t0.Add(30 * time.Hour), Through: "running-process", OK: true}
	must(p.Advance(t0.Add(30 * time.Hour)))
	sw := t0.Add(48 * time.Hour)
	must(p.RecordSwitch(sw))
	early := sw.Add(90 * 24 * time.Hour)
	if err := p.Advance(early); err == nil {
		t.Fatal("retired the old anchor before W + L + S")
	}
	if p.Rollback() == "" || !strings.Contains(p.Rollback(), "switch issuance back") {
		t.Fatal(p.Rollback())
	}
	must(p.Advance(p.RetireAfter()))
	must(p.Advance(p.RetireAfter()))
	if p.Step != Done {
		t.Fatal(p.Step)
	}
	t.Logf("retire after %s (switch %s + W 7d + L 90d + S 5m)", p.RetireAfter().Format(time.RFC3339), sw.Format(time.RFC3339))
}

// TestMLDSACertificates reads ML-DSA certificates (built by Python's
// cryptography) with Go 1.24, which parses them but cannot verify them,
// and names their key and signature algorithms from the OIDs of RFC 9881.
func TestMLDSACertificates(t *testing.T) {
	dir := t.TempDir()
	out, err := exec.Command("python3", "-I", "../lab/testdata/pq/mkpki.py", dir).CombinedOutput()
	if err != nil {
		t.Skip("python3 with ML-DSA not available: ", string(out))
	}
	for _, c := range []struct{ file, key, sig string }{
		{"pq/root.pem", "ML-DSA-87", "ML-DSA-87"}, {"pq/issuer.pem", "ML-DSA-65", "ML-DSA-87"}, {"pq/leaf.pem", "ML-DSA-65", "ML-DSA-65"},
		{"mixed/leaf.pem", "P-256", "ML-DSA-65"}, {"ec/leaf.pem", "P-256", "ECDSA-SHA384"},
	} {
		b, _ := os.ReadFile(filepath.Join(dir, c.file))
		cs, _ := pemCerts(string(b))
		if len(cs) != 1 || CertKeyAlg(cs[0]) != c.key || CertSigAlg(cs[0]) != c.sig {
			t.Errorf("%s: %d certs, key %s, signed %s", c.file, len(cs), CertKeyAlg(cs[0]), CertSigAlg(cs[0]))
		}
	}
	g := Collect(dir)
	t.Logf("anchors found in the lab PKI: %d; e.g. %s %s", len(g.Anchors), g.Anchors[0].Subject, g.Anchors[0].KeyAlg)
}
