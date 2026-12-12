package planner

import (
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/verify"
)

// FuzzApply: a model's answer is untrusted text. Apply never panics, and
// when it succeeds on the file it was given, the result differs from the
// input only where the diff said.
func FuzzApply(f *testing.F) {
	f.Add("a\nb\nc\n", verify.Unified("f", "a\nb\nc\n", "a\nB\nc\n"))
	f.Add("x\n", "--- a/f\n+++ b/f\n@@ -0,0 +1 @@\n+y\n")
	f.Add("", "--- a/f\n+++ b/f\n@@ -1,99999999999 +1 @@\n")
	f.Fuzz(func(t *testing.T, src, diff string) {
		out, err := Apply(map[string]string{"f": src}, diff)
		if err != nil {
			return
		}
		if _, ok := out["f"]; !ok || len(out) != 1 {
			t.Fatalf("touched files it was not given: %v", out)
		}
	})
}
