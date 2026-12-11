package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/evidence"
)

func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, _ := os.ReadFile(p)
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	return dst
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if d.IsDir() && d.Name() == ".autopilot" {
			return filepath.SkipDir
		}
		if !d.IsDir() {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(root, p)
			m[rel] = string(b)
		}
		return nil
	})
	return m
}

func cli(t *testing.T, want int, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code != want {
		t.Fatalf("autopilot %s: exit %d, want %d\n%s%s", strings.Join(args, " "), code, want, out.String(), errb.String())
	}
	return out.String()
}

// The design partner's session from the build plan: scan, fix, verify,
// evidence, then roll back and get the original tree back byte for byte.
func TestSession(t *testing.T) {
	root := copyDir(t, "../../internal/collect/testdata/repo")
	original := snapshot(t, root)
	acm := "../../internal/collect/testdata/acm-describe.json"

	var scan struct {
		Items []struct {
			Status  string `json:"status"`
			Due     string `json:"due"`
			Finding struct {
				ID, Client, Subject string
			} `json:"finding"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(cli(t, 0, "scan", "-now", "2026-12-17", "-json", "-acm-json", acm, root)), &scan); err != nil {
		t.Fatal(err)
	}
	if len(scan.Items) != 17 {
		t.Fatalf("%d items", len(scan.Items))
	}
	if s := scan.Items[0]; s.Status != "renewal-will-fail" {
		t.Fatalf("first item %+v", s)
	}
	table := cli(t, 0, "scan", "-now", "2026-12-17", root)
	t.Log("\n" + table)

	for _, want := range []struct{ client, subject string }{{"certbot", "api.example.com"}, {"acm-terraform", "aws_acm_certificate.api"}, {"cert-manager", "web/edge"}} {
		id := ""
		for _, it := range scan.Items {
			if it.Finding.Client == want.client && it.Finding.Subject == want.subject {
				id = it.Finding.ID
			}
		}
		fix := cli(t, 0, "fix", "-now", "2026-12-17", "-finding", id, root)
		if !strings.Contains(fix, "+++ b/") {
			t.Fatalf("fix printed no diff:\n%s", fix)
		}
		v := cli(t, 0, "verify", "-now", "2026-12-17", "-finding", id, root)
		if strings.Count(v, "pass ") != 3 {
			t.Fatalf("verify:\n%s", v)
		}
		ev := filepath.Join(t.TempDir(), "evidence.json")
		cli(t, 0, "evidence", "-now", "2026-12-17", "-finding", id, "-o", ev, root)
		var b evidence.Bundle
		raw, _ := os.ReadFile(ev)
		if err := json.Unmarshal(raw, &b); err != nil || !b.Valid() || len(b.Results) != 3 || b.Files[0].Diff == "" {
			t.Fatalf("evidence invalid: %v", err)
		}
		// Closing the record with the post-merge self-check reseals it.
		rep := filepath.Join(t.TempDir(), "check.json")
		os.WriteFile(rep, []byte(`{"host":"api.example.com","checked_at":"2027-01-20T10:00:00Z","verdict":"pass",
			"chains":[{"leaf_key":"rsa3072","served_paths":[[{"subject":"CN=WR1","key":"RSA 2048"}]]}]}`), 0o644)
		cli(t, 0, "evidence", "-now", "2026-12-17", "-finding", id, "-closure", rep, "-o", ev, root)
		var closed evidence.Bundle
		raw, _ = os.ReadFile(ev)
		if err := json.Unmarshal(raw, &closed); err != nil || !closed.Valid() || closed.Closure == nil ||
			closed.Closure.Verdict != "pass" || closed.Digest == b.Digest {
			t.Fatalf("closed evidence: %v %+v", err, closed.Closure)
		}
		cli(t, 0, "rollback", "-finding", id, root)
	}
	// A change made only of commands (an ACM certificate managed by hand
	// through the API) has no files but still has state, checks and evidence.
	for _, it := range scan.Items {
		if it.Finding.Client == "acm-api" && it.Status == "affected" {
			fix := cli(t, 0, "fix", "-now", "2026-12-17", "-acm-json", acm, "-finding", it.Finding.ID, root)
			if !strings.Contains(fix, "aws acm request-certificate") {
				t.Fatalf("ACM API change:\n%s", fix)
			}
			if v := cli(t, 0, "verify", "-now", "2026-12-17", "-acm-json", acm, "-finding", it.Finding.ID, root); strings.Count(v, "pass ") != 3 {
				t.Fatalf("verify ACM API change:\n%s", v)
			}
			ev := filepath.Join(t.TempDir(), "evidence.json")
			cli(t, 0, "evidence", "-now", "2026-12-17", "-acm-json", acm, "-finding", it.Finding.ID, "-o", ev, root)
			cli(t, 0, "rollback", "-finding", it.Finding.ID, root)
		}
	}
	os.RemoveAll(filepath.Join(root, ".autopilot"))
	after := snapshot(t, root)
	if len(after) != len(original) {
		t.Fatalf("%d files after, %d before", len(after), len(original))
	}
	for p, b := range original {
		if after[p] != b {
			t.Fatalf("%s differs after rollback", p)
		}
	}
	if out := cli(t, 0, "deadline", "-validity", "198", "-renew-before", "45"); !strings.Contains(out, "2026-10-13") {
		t.Fatalf("deadline: %s", out)
	}
	// A first sweep has no previous run to compare with; it must still run.
	targets := filepath.Join(t.TempDir(), "targets.csv")
	os.WriteFile(targets, []byte("tenant,host\nacme,127.0.0.1\n"), 0o644)
	out := filepath.Join(t.TempDir(), "rows.json")
	cli(t, 0, "sweep", "-targets", targets, "-previous", filepath.Join(t.TempDir(), "absent.json"), "-out", out)
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("sweep wrote no rows: %v", err)
	}
	cli(t, 1, "fix", "-finding", "nope", root)
	for _, it := range scan.Items {
		if it.Status == "unknown" {
			cli(t, 1, "fix", "-now", "2026-12-17", "-finding", it.Finding.ID, root) // must measure first
			break
		}
	}
}

// fix keeps the original for rollback, so a second fix over the first
// would overwrite it; and rollback over a file edited since fix would
// discard the edit. Both are refused.
func TestFixAndRollbackGuards(t *testing.T) {
	root := copyDir(t, "../../internal/collect/testdata/repo")
	conf := filepath.Join(root, "letsencrypt/renewal/api.example.com.conf")
	original, _ := os.ReadFile(conf)
	var id string
	var scan struct {
		Items []struct {
			Finding struct{ ID, Client, Subject string } `json:"finding"`
		} `json:"items"`
	}
	json.Unmarshal([]byte(cli(t, 0, "scan", "-now", "2026-12-17", "-json", root)), &scan)
	for _, it := range scan.Items {
		if it.Finding.Client == "certbot" && it.Finding.Subject == "api.example.com" {
			id = it.Finding.ID
		}
	}
	cli(t, 0, "fix", "-now", "2026-12-17", "-finding", id, root)
	cli(t, 1, "fix", "-now", "2026-12-17", "-finding", id, "-target", "rsa4096", root)
	fixed, _ := os.ReadFile(conf)
	os.WriteFile(conf, append(fixed, "# edited by hand\n"...), 0o644)
	cli(t, 1, "rollback", "-finding", id, root)
	if b, _ := os.ReadFile(conf); !strings.HasSuffix(string(b), "# edited by hand\n") {
		t.Fatal("refused rollback still changed the file")
	}
	out := cli(t, 0, "rollback", "-force", "-finding", id, root)
	if b, _ := os.ReadFile(conf); string(b) != string(original) || !strings.Contains(out, "rolled back") {
		t.Fatalf("forced rollback did not restore the original:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(root, ".autopilot", id)); !os.IsNotExist(err) {
		t.Fatalf("state left after rollback: %v", err)
	}
	cli(t, 0, "fix", "-now", "2026-12-17", "-finding", id, root) // free to fix again
	cli(t, 0, "rollback", "-finding", id, root)
	if b, _ := os.ReadFile(conf); string(b) != string(original) {
		t.Fatal("rollback after a clean fix did not restore the original")
	}
}
