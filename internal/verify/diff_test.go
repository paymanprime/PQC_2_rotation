package verify

import (
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The diff must be one that patch(1) applies exactly.
func TestUnifiedAppliesWithPatch(t *testing.T) {
	if _, err := exec.LookPath("patch"); err != nil {
		t.Skip("patch not installed")
	}
	rng := rand.New(rand.NewSource(7))
	words := []string{"alpha", "beta", "gamma", "key_type = ecdsa", "size: 256", "}", "", "  nested: x"}
	for trial, applied := 0, 0; applied < 300; trial++ {
		empty := trial%25 == 24 // one side empty
		var a []string
		for i := 0; i < 5+rng.Intn(40); i++ {
			a = append(a, words[rng.Intn(len(words))])
		}
		b := append([]string{}, a...)
		for e := 0; e < 1+rng.Intn(4); e++ {
			i := rng.Intn(len(b) + 1)
			switch rng.Intn(3) {
			case 0:
				b = append(b[:i], append([]string{"inserted " + words[rng.Intn(len(words))]}, b[i:]...)...)
			case 1:
				if i < len(b) {
					b = append(b[:i], b[i+1:]...)
				}
			case 2:
				if i < len(b) {
					b[i] = "changed " + b[i]
				}
			}
		}
		as, bs := strings.Join(a, "\n")+"\n", strings.Join(b, "\n")+"\n"
		if trial%4 == 3 { // no newline at the end of either file
			as, bs = strings.TrimSuffix(as, "\n"), strings.TrimSuffix(bs, "\n")
		}
		if empty {
			as = ""
		}
		if as == bs {
			continue
		}
		applied++
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "f"), []byte(as), 0o644)
		os.WriteFile(filepath.Join(dir, "d"), []byte(Unified("f", as, bs)), 0o644)
		cmd := exec.Command("patch", "-p1", "-s", "-i", "d")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("trial %d: patch failed: %v\n%s\n%s", trial, err, out, Unified("f", as, bs))
		}
		got, _ := os.ReadFile(filepath.Join(dir, "f"))
		if string(got) != bs {
			t.Fatalf("trial %d: patched file differs", trial)
		}
	}
}
