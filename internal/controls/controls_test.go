package controls

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type result struct {
	Control, Subject string
	Pass             bool
	Exempt           string
}

func run(t *testing.T, dir string, extra ...string) ([]result, string) {
	out := filepath.Join(t.TempDir(), "r.json")
	cmd := exec.Command("python3", append([]string{"-I", "../../scripts/controls/check.py", dir, "--json", out}, extra...)...)
	text, _ := cmd.CombinedOutput()
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	var rs []result
	json.Unmarshal(b, &rs)
	return rs, string(text)
}

func TestTerraformControls(t *testing.T) {
	if exec.Command("python3", "-I", "-c", "import hcl2").Run() != nil {
		t.Skip("python-hcl2 not installed")
	}
	fails := func(rs []result) (n int, which []string) {
		for _, r := range rs {
			if !r.Pass {
				n++
				which = append(which, r.Control+" "+r.Subject)
			}
		}
		return
	}
	s6, text := run(t, "../../deploy/terraform/stage6")
	if n, w := fails(s6); n != 0 {
		t.Fatalf("Stage 6 fails %d: %v\n%s", n, w, text)
	}
	s5, text := run(t, "../../deploy/terraform/stage5")
	if n, w := fails(s5); n != 0 {
		t.Fatalf("Stage 5 fails %d: %v\n%s", n, w, text)
	}
	// Values that are variables are read from production's tfvars: with
	// staging's, the database may be deleted, and BAK-1 says so.
	st, _ := run(t, "../../deploy/terraform/stage6", "--vars", "../../deploy/terraform/stage6/env/staging.tfvars")
	if n, w := fails(st); n != 1 || !strings.Contains(w[0], "BAK-1 aws_db_instance.this deletion protection") {
		t.Fatalf("Stage 6 with staging's values: %v", w)
	}
	// Stage 6: RES-1 covers dedicated cells. A cell whose name, environment
	// file and state key disagree fails.
	cells := map[string]func(tfvars, hcl string) (string, string){
		"cell named differently": func(tv, h string) (string, string) {
			return strings.Replace(tv, `cell                = "ded-bigco"`, `cell                = "ded-bigcorp"`, 1), h
		},
		"state shared with production": func(tv, h string) (string, string) {
			return tv, strings.Replace(h, "selfcheck/ded-bigco/terraform.tfstate", "selfcheck/terraform.tfstate", 1)
		},
		"cell missing": func(tv, h string) (string, string) {
			return strings.Replace(tv, "cell                = \"ded-bigco\"\n", "", 1), h
		},
	}
	for name, edit := range cells {
		dir := copyStage(t, "../../deploy/terraform/stage6")
		tv, _ := os.ReadFile(filepath.Join(dir, "env/ded-bigco.tfvars"))
		h, _ := os.ReadFile(filepath.Join(dir, "env/ded-bigco.hcl"))
		ntv, nh := edit(string(tv), string(h))
		if ntv == string(tv) && nh == string(h) {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		os.WriteFile(filepath.Join(dir, "env/ded-bigco.tfvars"), []byte(ntv), 0o644)
		os.WriteFile(filepath.Join(dir, "env/ded-bigco.hcl"), []byte(nh), 0o644)
		rs, _ := run(t, dir)
		if n, w := fails(rs); n != 1 || !strings.HasPrefix(w[0], "RES-1 env ded-bigco") {
			t.Errorf("%s: %v", name, w)
		}
	}
	// RES-1 is why Stage 5 exists as a directory: Stage 4 wrote the region
	// and the partition into its files, and its environments name no region.
	s4, _ := run(t, "../../deploy/terraform/stage4")
	n4, w4 := fails(s4)
	for _, w := range w4 {
		if !strings.HasPrefix(w, "RES-1 ") {
			t.Errorf("Stage 4 fails other than RES-1: %s", w)
		}
	}
	if n4 == 0 {
		t.Error("RES-1 passes on Stage 4")
	}
	s3, _ := run(t, "../../deploy/terraform/stage3")
	n3, w3 := fails(s3)
	bad, _ := run(t, "testdata/bad")
	nb, wb := fails(bad)
	t.Logf("Stage 6: %d checks, 0 failed; Stage 5: %d checks, 0 failed; Stage 4: %d failed (RES-1); Stage 3: %d failed %v; bad fixture: %d failed %v", len(s6), len(s5), n4, n3, w3, nb, wb)
	for _, want := range []string{"NET-1 aws_security_group.ssh ingress 22", "ENC-1 aws_db_instance.db", "BAK-1 aws_db_instance.db backups", "IAM-1 aws_iam_role_policy.admin",
		"ENC-2 aws_kms_key.data", "LOG-2 aws_cloudwatch_log_group.forever", "NET-1 aws_db_instance.db not public", "LOG-1 aws_cloudtrail present"} {
		if !strings.Contains(strings.Join(wb, "\n"), want) {
			t.Errorf("bad fixture: missed %s", want)
		}
	}
	auto := map[string]bool{}
	for _, c := range Catalogue {
		if c.Auto {
			auto[c.ID] = true
		}
	}
	for _, r := range s6 {
		if !auto[r.Control] {
			t.Errorf("check %s is not an automated control in the catalogue", r.Control)
		}
	}
}

// copyStage copies a Terraform directory (files and env/) to a temporary
// directory, for checks run on an edited copy.
func copyStage(t *testing.T, src string) string {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "env"), 0o755)
	for _, pat := range []string{"*.tf", "env/*"} {
		fs, _ := filepath.Glob(filepath.Join(src, pat))
		for _, f := range fs {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			rel, _ := filepath.Rel(src, f)
			os.WriteFile(filepath.Join(dir, rel), b, 0o644)
		}
	}
	return dir
}
