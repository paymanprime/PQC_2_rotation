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
	s4, text := run(t, "../../deploy/terraform/stage4")
	if n, w := fails(s4); n != 0 {
		t.Fatalf("Stage 4 fails %d: %v\n%s", n, w, text)
	}
	// Values that are variables are read from production's tfvars: with
	// staging's, the database may be deleted, and BAK-1 says so.
	st, _ := run(t, "../../deploy/terraform/stage4", "--vars", "../../deploy/terraform/stage4/env/staging.tfvars")
	if n, w := fails(st); n != 1 || !strings.Contains(w[0], "BAK-1 aws_db_instance.this deletion protection") {
		t.Fatalf("Stage 4 with staging's values: %v", w)
	}
	s3, _ := run(t, "../../deploy/terraform/stage3")
	n3, w3 := fails(s3)
	bad, _ := run(t, "testdata/bad")
	nb, wb := fails(bad)
	t.Logf("Stage 4: %d checks, 0 failed; Stage 3: %d failed %v; bad fixture: %d failed %v", len(s4), n3, w3, nb, wb)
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
	for _, r := range s4 {
		if !auto[r.Control] {
			t.Errorf("check %s is not an automated control in the catalogue", r.Control)
		}
	}
}
