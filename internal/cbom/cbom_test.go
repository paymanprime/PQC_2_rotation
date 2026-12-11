package cbom

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/queue"
	"github.com/paymanprime/rotation_pqc/internal/tokenkey"
)

// TestSchema builds a CBOM from the fixture repositories and validates it
// with an independent validator (Python jsonschema) against CycloneDX's
// published 1.6 schema.
func TestSchema(t *testing.T) {
	now := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	sc, err := collect.Scan("../collect/testdata/repo")
	if err != nil {
		t.Fatal(err)
	}
	items := queue.Build(catalogue.Seed(), sc.Findings, queue.Options{Now: now, Margin: 7 * 24 * time.Hour})
	kx, _, _ := kex.Nginx("../kex/testdata/repo", kex.OpenSSLVersion{})
	kx = append(kx, kex.SSHD("../kex/testdata/repo", kex.SSHVersion{})...)
	b := Build(Input{Repository: "acme/infra", Commit: "0123abc", Certs: items, Kex: kx, Tokens: tokenkey.Collect("../tokenkey/testdata/repo"),
		Now: now, Serial: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", Tool: "1.5.0"})
	out, _ := json.MarshalIndent(b, "", "  ")
	path := filepath.Join(t.TempDir(), "cbom.json")
	os.WriteFile(path, out, 0o644)
	kinds := map[string]int{}
	for _, c := range b.Components {
		kinds[c.Crypto.AssetType]++
	}
	t.Logf("components by asset type: %v; dependencies %d; %d bytes", kinds, len(b.Dependencies), len(out))
	if kinds["certificate"] < 10 || kinds["protocol"] < 4 || kinds["algorithm"] < 5 || kinds["related-crypto-material"] < 13 {
		t.Fatal("too few components")
	}
	// Every reference resolves to a component.
	refs := map[string]bool{}
	for _, c := range b.Components {
		refs[c.BOMRef] = true
	}
	for _, d := range b.Dependencies {
		for _, r := range append([]string{d.Ref}, d.DependsOn...) {
			if !refs[r] {
				t.Fatalf("dangling reference %s", r)
			}
		}
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	cmd := exec.Command(py, "-I", "testdata/validate.py", "testdata/schema", path)
	res, err := cmd.CombinedOutput()
	if strings.Contains(string(res), "No module named") {
		t.Skip("python jsonschema not installed")
	}
	t.Logf("validator: %s", strings.TrimSpace(string(res)))
	if err != nil {
		t.Fatal("CBOM does not validate")
	}
	// The validator is not vacuous: a wrong asset type and a malformed
	// date are both rejected.
	bad := strings.Replace(string(out), `"assetType": "protocol"`, `"assetType": "handshake"`, 1)
	bad = strings.Replace(bad, `"timestamp": "`, `"timestamp": "soon `, 1)
	os.WriteFile(path, []byte(bad), 0o644)
	res, err = exec.Command(py, "-I", "testdata/validate.py", "testdata/schema", path).CombinedOutput()
	if err == nil || !strings.Contains(string(res), "handshake") || !strings.Contains(string(res), "2 errors") {
		t.Fatalf("broken CBOM accepted: %s", res)
	}
	t.Logf("broken copy: %s", strings.ReplaceAll(strings.TrimSpace(string(res)), "\n", "; "))
}
