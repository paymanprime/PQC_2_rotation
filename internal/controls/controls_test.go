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
	s5, text := run(t, "../../deploy/terraform/stage5")
	if n, w := fails(s5); n != 0 {
		t.Fatalf("Stage 5 fails %d: %v\n%s", n, w, text)
	}
	// Values that are variables are read from production's tfvars: with
	// staging's, the database may be deleted, and BAK-1 says so.
	st, _ := run(t, "../../deploy/terraform/stage5", "--vars", "../../deploy/terraform/stage5/env/staging.tfvars")
	if n, w := fails(st); n != 1 || !strings.Contains(w[0], "BAK-1 aws_db_instance.this deletion protection") {
		t.Fatalf("Stage 5 with staging's values: %v", w)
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
	t.Logf("Stage 5: %d checks, 0 failed; Stage 4: %d failed (RES-1); Stage 3: %d failed %v; bad fixture: %d failed %v", len(s5), n4, n3, w3, nb, wb)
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
	for _, r := range s5 {
		if !auto[r.Control] {
			t.Errorf("check %s is not an automated control in the catalogue", r.Control)
		}
	}
}
