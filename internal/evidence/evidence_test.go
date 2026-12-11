package evidence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/queue"
	"github.com/paymanprime/rotation_pqc/internal/template"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

func TestDigest(t *testing.T) {
	now := time.Date(2027, 1, 12, 9, 0, 0, 0, time.UTC)
	it := queue.Item{Finding: collect.Finding{ID: "8c1746fc", Client: "acm-terraform", Subject: "aws_acm_certificate.api", KeyType: "ec256"}, Status: "affected", Target: "ec384"}
	c := template.Change{Target: "ec384", Template: template.Version, Files: []template.FileEdit{{Path: "main.tf", Before: "a\n", After: "b\n"}}}
	res := []verify.Result{{Property: "V1 applies cleanly", Pass: true}}
	b1, b2 := New("autopilot 0.1.0", now, it, c, res), New("autopilot 0.1.0", now, it, c, res)
	if b1.Digest != b2.Digest || !b1.Valid() {
		t.Fatal("digest not deterministic")
	}
	// A stored bundle that is edited no longer validates.
	var back Bundle
	if err := json.Unmarshal(b1.Marshal(), &back); err != nil || !back.Valid() {
		t.Fatalf("round trip: %v %v", err, back.Valid())
	}
	back.Results[0].Pass = false
	if back.Valid() {
		t.Fatal("edited bundle still validates")
	}
	b1.Close(Closure{Host: "api.example.com", CheckedAt: now.Add(48 * time.Hour), Verdict: "pass", KeyType: "ec384"})
	if !b1.Valid() || b1.Digest == b2.Digest {
		t.Fatal("closure not sealed")
	}
}
