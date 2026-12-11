package rollout

import (
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/canary"
	"github.com/paymanprime/rotation_pqc/internal/logtap"
)

func TestPlan(t *testing.T) {
	p := &Plan{Steps: []Step{{Name: "web-1"}, {Name: "pool web"}, {Name: "all regions"}}}
	if p.Apply(canary.Decision{Action: canary.Continue}) != "" || p.State != Running {
		t.Fatal("continue")
	}
	p.Apply(canary.Decision{Action: canary.Promote})
	p.Apply(canary.Decision{Action: canary.Promote})
	if p.At != 2 || p.State != Running {
		t.Fatalf("at %d %s", p.At, p.State)
	}
	if got := p.Apply(canary.Decision{Action: canary.Rollback, Reason: "x"}); got != "roll back all regions: x" || p.State != RolledBack {
		t.Fatal(got)
	}
	if p.Apply(canary.Decision{Action: canary.Promote}) != "" {
		t.Fatal("acted after rollback")
	}
}

func TestWindows(t *testing.T) {
	a, b := logtap.NewTally(), logtap.NewTally()
	a.Handshakes["go"], a.Handshakes["unclassified"], a.Failures["unclassified"] = 10, 4, 4
	b.Handshakes["go"], b.Handshakes["java"] = 9, 5
	ws := Windows(a, b)
	if len(ws) != 3 || ws[1].Class != "java" || ws[1].Canary.Handshakes != 0 || ws[2].Canary.Failures != 4 {
		t.Fatalf("%+v", ws)
	}
}
