package corpus

import (
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

// TestSeedCorpus is the release gate: precision at least 0.95 on the
// labelled corpus. Recall is reported, not gated.
func TestSeedCorpus(t *testing.T) {
	s, err := Evaluate("testdata/cases", scanjob.Input{Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), Margin: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range s.Cases {
		t.Logf("%-18s TP %d FP %v FN %v status %v", c.Name, len(c.TP), c.FP, c.FN, c.StatusMismatch)
	}
	t.Logf("cases %d: TP %d FP %d FN %d, precision %.3f, recall %.3f, status disagreements %d",
		len(s.Cases), s.TP, s.FP, s.FN, s.Precision(), s.Recall(), s.StatusWrong)
	if s.Precision() < 0.95 {
		t.Errorf("precision %.3f below the 0.95 gate", s.Precision())
	}
}
