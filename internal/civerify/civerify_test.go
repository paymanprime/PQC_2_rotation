package civerify

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

var in = scanjob.Input{Now: time.Date(2027, 8, 2, 0, 0, 0, 0, time.UTC), Margin: 7 * 24 * time.Hour}

const nginxConf = `events {}
http {
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve %s;
    server { listen 443 ssl; ssl_certificate /etc/ssl/site.pem; ssl_certificate_key /etc/ssl/site.key; }
}
`

const elbTF = `resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.web.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "%s"
  certificate_arn   = aws_acm_certificate.web.arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}
`

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for p, c := range files {
		full := filepath.Join(d, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func sprintf(f, v string) string { return strings.Replace(f, "%s", v, 1) }

// The scenarios are the changes a CI check sees: from this product, from
// another tool, from a coding agent, and from a person.
func TestJudge(t *testing.T) {
	base := map[string]string{
		"etc/nginx/nginx.conf": sprintf(nginxConf, "X25519:prime256v1:secp384r1"),
		"infra/lb.tf":          sprintf(elbTF, "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
		"README.md":            "service\n",
	}
	with := func(p, c string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		if c == "" {
			delete(m, p)
		} else {
			m[p] = c
		}
		return m
	}
	cases := []struct {
		name    string
		head    map[string]string
		verdict Verdict
		outcome Outcome
	}{
		{"template's change: hybrid group first, its own tier", with("etc/nginx/nginx.conf", sprintf(nginxConf, "?X25519MLKEM768/X25519:prime256v1:secp384r1")), Pass, Improved},
		{"agent's partial fix: hybrid group, one tier", with("etc/nginx/nginx.conf", sprintf(nginxConf, "X25519MLKEM768:X25519:prime256v1:secp384r1")), Pass, Improved},
		{"agent's wrong name: pre-standard Kyber", with("etc/nginx/nginx.conf", sprintf(nginxConf, "X25519Kyber768Draft00:X25519:prime256v1")), Neutral, Unchanged},
		{"person's downgrade: load balancer back to a 2016 policy", with("infra/lb.tf", sprintf(elbTF, "ELBSecurityPolicy-2016-08")), Fail, Introduced},
		{"tool's edit breaks the file", with("etc/nginx/nginx.conf", "events {}\nhttp {\n  ssl_ecdh_curve X25519MLKEM768\n"), Fail, Broken},
		{"documentation only", with("README.md", "service, now with docs\n"), Neutral, ""},
	}
	b := tree(t, base)
	for _, c := range cases {
		h := tree(t, c.head)
		r, err := Judge(b, h, in)
		if err != nil {
			t.Fatal(err)
		}
		var got Outcome
		for _, it := range r.Items {
			got = it.Outcome
			t.Logf("%-58s %-8s %-10s %s: %s", c.name, r.Verdict, it.Outcome, it.Subject, it.Detail)
		}
		if len(r.Items) == 0 {
			t.Logf("%-58s %-8s (no setting changed; %d files)", c.name, r.Verdict, len(r.ChangedFiles))
		}
		if r.Verdict != c.verdict || got != c.outcome {
			t.Errorf("%s: verdict %s outcome %q, want %s %q", c.name, r.Verdict, got, c.verdict, c.outcome)
		}
		if (r.ExitCode(false) == 1) != (c.verdict == Fail) {
			t.Errorf("%s: exit code %d", c.name, r.ExitCode(false))
		}
	}
}

// TestReportsAgainstSchemas writes the SARIF log for a failing change and
// validates it against the OASIS SARIF 2.1.0 schema with an independent
// validator, then checks the Code Quality report's required fields.
func TestReportsAgainstSchemas(t *testing.T) {
	b := tree(t, map[string]string{"etc/nginx/nginx.conf": sprintf(nginxConf, "X25519MLKEM768:X25519"), "infra/lb.tf": sprintf(elbTF, "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")})
	h := tree(t, map[string]string{"etc/nginx/nginx.conf": sprintf(nginxConf, "X25519:prime256v1"), "infra/lb.tf": sprintf(elbTF, "ELBSecurityPolicy-2016-08")})
	r, err := Judge(b, h, in)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != Fail {
		t.Fatalf("verdict %s", r.Verdict)
	}
	s, err := r.SARIF("v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "out.sarif"), s, 0o644)
	if exec.Command("python3", "-I", "-c", "import jsonschema").Run() == nil {
		script := `import json, sys, jsonschema
schema = json.load(open(sys.argv[1])); doc = json.load(open(sys.argv[2]))
jsonschema.Draft4Validator.check_schema(schema)
errs = sorted(jsonschema.Draft4Validator(schema).iter_errors(doc), key=lambda e: list(e.path))
print("errors", len(errs)); [print(e.message) for e in errs[:5]]`
		out, err := exec.Command("python3", "-I", "-c", script, "testdata/sarif-schema-2.1.0.json", filepath.Join(dir, "out.sarif")).CombinedOutput()
		t.Logf("SARIF against the OASIS schema: %s", strings.TrimSpace(string(out)))
		if err != nil || !strings.Contains(string(out), "errors 0") {
			t.Fatalf("schema validation failed: %v", err)
		}
	} else {
		t.Log("python jsonschema not installed: SARIF structure checked in Go only")
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	json.Unmarshal(s, &log)
	levels := map[string]string{}
	for _, x := range log.Runs[0].Results {
		levels[x.RuleID] = x.Level
	}
	t.Logf("SARIF results: %v", levels)
	if log.Version != "2.1.0" || levels["tls.groups.explicit-no-hybrid"] != "error" || levels["tls.elb.policy-legacy"] != "error" {
		t.Fatalf("results %v", levels)
	}
	cq, _ := r.CodeQuality()
	var issues []map[string]any
	json.Unmarshal(cq, &issues)
	for _, is := range issues {
		for _, k := range []string{"description", "check_name", "fingerprint", "severity", "location"} {
			if _, ok := is[k]; !ok {
				t.Fatalf("code quality issue lacks %s: %v", k, is)
			}
		}
	}
	t.Logf("Code Quality issues: %d; first: %v", len(issues), issues[0]["severity"])
	if !strings.Contains(r.Markdown(), "FAIL") {
		t.Fatal(r.Markdown())
	}
}

// TestFingerprintStable: the same setting and rule give the same
// fingerprint in every run, and different settings different ones.
func TestFingerprintStable(t *testing.T) {
	a := Fingerprint("etc/nginx/nginx.conf", "http ssl_ecdh_curve", "tls.groups.explicit-no-hybrid")
	if a != Fingerprint("etc/nginx/nginx.conf", "http ssl_ecdh_curve", "tls.groups.explicit-no-hybrid") ||
		a == Fingerprint("etc/nginx/nginx.conf", "server ssl_ecdh_curve", "tls.groups.explicit-no-hybrid") {
		t.Fatal("fingerprint")
	}
}

// TestCITemplates checks the published GitHub Action and GitLab component:
// both verify the release checksum before running it, both check out the
// base commit, and no workflow expression is expanded inside a shell script
// (the script-injection pattern); inputs reach scripts only as variables.
func TestCITemplates(t *testing.T) {
	if exec.Command("python3", "-I", "-c", "import yaml").Run() != nil {
		t.Skip("PyYAML not installed")
	}
	script := `import yaml, sys
a = yaml.safe_load(open(sys.argv[1]))
assert a["runs"]["using"] == "composite"
runs = [s["run"] for s in a["runs"]["steps"] if "run" in s]
assert all("${{" not in r for r in runs), "expression inside a script"
body = "\n".join(runs)
assert "sha256sum -c" in body and "git worktree add" in body
spec, job = list(yaml.safe_load_all(open(sys.argv[2])))
j = job["autopilot-verify"]; s = "\n".join(j["script"])
assert "sha256sum -c" in s and "CI_MERGE_REQUEST_DIFF_BASE_SHA" in s
assert j["artifacts"]["reports"]["codequality"] == "gl-code-quality-report.json"
assert all("$[[" not in line for line in j["script"]), "input inside a script"
print("ok", len(runs), "scripts;", len(j["script"]), "component lines")`
	out, err := exec.Command("python3", "-I", "-c", script, "../../ci/github/verify/action.yml", "../../ci/gitlab/templates/verify.yml").CombinedOutput()
	t.Logf("%s", strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
}
