package template_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/deadline"
	"github.com/paymanprime/rotation_pqc/internal/queue"
	"github.com/paymanprime/rotation_pqc/internal/template"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

const repo = "../collect/testdata/repo"

func items(t *testing.T, root string) []queue.Item {
	t.Helper()
	res, err := collect.Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	return queue.Build(catalogue.Seed(), res.Findings, queue.Options{Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), Margin: 7 * deadline.Day})
}

// remake re-runs the whole pipeline on a changed tree for the same finding.
func remake(it queue.Item) func(string) (template.Change, error) {
	return func(root string) (template.Change, error) {
		res, err := collect.Scan(root)
		if err != nil {
			return template.Change{}, err
		}
		for _, f := range res.Findings {
			if f.Client == it.Finding.Client && f.File == it.Finding.File && f.Subject == it.Finding.Subject {
				nit := it
				nit.Finding = f
				return template.Make(root, nit)
			}
		}
		return template.Change{}, os.ErrNotExist
	}
}

// Every finding that is not compliant gets a change that passes V1, V7 and V8.
func TestEveryTemplateVerifies(t *testing.T) {
	lab, err := verify.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	cat := catalogue.Seed()
	n := 0
	for _, it := range items(t, repo) {
		if it.Status == "compliant" {
			continue
		}
		n++
		name := it.Finding.Client + " " + it.Finding.Subject
		c, err := template.Make(repo, it)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		v1 := verify.V1(repo, c, it.Finding.Subject)
		v7 := verify.V7(lab, cat, it.Finding.CA, it.Finding.KeyType, c.Target, "lab.example.test", catalogue.Chrome)
		v8 := verify.V8(repo, c, remake(it))
		for _, r := range []verify.Result{v1, v7, v8} {
			if !r.Pass {
				t.Errorf("%s: %s failed: %s", name, r.Property, r.Detail)
			}
		}
		if len(c.Commands) == 0 {
			t.Errorf("%s: no commands", name)
		}
	}
	if n != 11 {
		t.Fatalf("%d changes, want 11", n)
	}
}

func TestCRLFPreserved(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "renewal")
	os.MkdirAll(p, 0o755)
	src := "version = 2.11.0\r\n[renewalparams]\r\nserver = https://dv.acme-v02.api.pki.goog/directory\r\nkey_type = ecdsa\r\n"
	os.WriteFile(filepath.Join(p, "crlf.example.com.conf"), []byte(src), 0o644)
	it := items(t, dir)[0]
	c, err := template.Make(dir, it)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(c.Files[0].After, "\r\n") != strings.Count(c.Files[0].After, "\n") {
		t.Fatalf("line endings mixed: %q", c.Files[0].After)
	}
	if r := verify.V8(dir, c, remake(it)); !r.Pass {
		t.Fatal(r.Detail)
	}
}

// Golden diffs for the report: the exact text a design partner reviews.
func TestGoldenDiffs(t *testing.T) {
	for _, it := range items(t, repo) {
		key := it.Finding.Client + "|" + it.Finding.Subject
		if key != "certbot|api.example.com" && key != "cert-manager|web/edge" && key != "acm-terraform|aws_acm_certificate.api" {
			continue
		}
		c, err := template.Make(repo, it)
		if err != nil {
			t.Fatal(err)
		}
		d := verify.Unified(c.Files[0].Path, c.Files[0].Before, c.Files[0].After)
		out := filepath.Join("testdata", "golden", strings.NewReplacer("|", "_", "/", "_", ".", "_").Replace(key)+".diff")
		if os.Getenv("UPDATE_GOLDEN") != "" {
			os.MkdirAll(filepath.Dir(out), 0o755)
			os.WriteFile(out, []byte(d), 0o644)
		}
		want, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("%s: %v (run with UPDATE_GOLDEN=1)", key, err)
		}
		if string(want) != d {
			t.Errorf("%s: diff changed:\n%s", key, d)
		}
	}
}
