package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	clean := `{"PRs":[{"Number":1,"Author":"ana","MergedAt":"2027-07-02T10:00:00Z","Approvals":[{"By":"ben","At":"2027-07-02T09:00:00Z"}],"ChecksPassed":true}],
"Records":[{"Kind":"access-review","Done":"2027-07-01T10:00:00Z","By":"ana"},{"Kind":"restore-test","Done":"2027-07-02T10:00:00Z","By":"ben"}],
"HeadDays":{"2027-07-01":true,"2027-07-02":true}}`
	p := filepath.Join(dir, "pop.json")
	os.WriteFile(p, []byte(clean), 0o600)
	var out, errw bytes.Buffer
	if code := run([]string{"-from", "2027-07-01", "-to", "2027-07-03", "-seed", "s", p}, &out, &errw); code != 0 {
		t.Fatalf("clean population: %d\n%s%s", code, out.String(), errw.String())
	}
	if !strings.Contains(out.String(), "| CHG-1a | per-event | 1 | 1 | 0 |") || !strings.Contains(out.String(), "No exceptions.") {
		t.Fatalf("report:\n%s", out.String())
	}
	// A self-approved pull request is an exception.
	os.WriteFile(p, []byte(strings.Replace(clean, `"By":"ben","At":"2027-07-02T09`, `"By":"ana","At":"2027-07-02T09`, 1)), 0o600)
	out.Reset()
	if code := run([]string{"-from", "2027-07-01", "-to", "2027-07-03", "-seed", "s", p}, &out, &errw); code != 1 || !strings.Contains(out.String(), "PR#1: no approval by another person") {
		t.Fatalf("self-approval: %d\n%s", code, out.String())
	}
	os.WriteFile(p, []byte(`{"Unknown":1}`), 0o600)
	if code := run([]string{"-from", "2027-07-01", "-to", "2027-07-03", "-seed", "s", p}, &out, &errw); code != 2 {
		t.Fatalf("unknown field: %d", code)
	}
	if code := run([]string{"-from", "2027-07-03", "-to", "2027-07-01", "-seed", "s", p}, &out, &errw); code != 2 {
		t.Fatalf("reversed period: %d", code)
	}
}
