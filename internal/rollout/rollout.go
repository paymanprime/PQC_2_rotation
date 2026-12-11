// Package rollout connects the log taps to the canary controller and walks
// a rollout plan. The controller recommends; the customer's deployment
// system moves traffic. A plan is a list of steps in the shape that system
// allows (one host of a pool, one listener, one region, a DNS weight).
package rollout

import (
	"fmt"
	"sort"

	"github.com/paymanprime/rotation_pqc/internal/canary"
	"github.com/paymanprime/rotation_pqc/internal/logtap"
)

// Windows pairs the canary arm's counts with the control arm's for one
// interval, class by class. A class seen on one arm only gets zero counts
// on the other.
func Windows(canaryArm, controlArm *logtap.Tally) []canary.Window {
	names := map[string]bool{}
	for n := range canaryArm.Handshakes {
		names[n] = true
	}
	for n := range controlArm.Handshakes {
		names[n] = true
	}
	var out []canary.Window
	for n := range names {
		out = append(out, canary.Window{Class: n,
			Canary:  canary.Counts{Handshakes: canaryArm.Handshakes[n], Failures: canaryArm.Failures[n]},
			Control: canary.Counts{Handshakes: controlArm.Handshakes[n], Failures: controlArm.Failures[n]}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out
}

type Step struct {
	Name  string `json:"name"`  // "web-1 of pool web", "listener 443, us-east-1"
	Share string `json:"share"` // the traffic share the customer's system gives it, as they describe it
}

type State string

const (
	Running    State = "running"
	Done       State = "done"
	RolledBack State = "rolled-back"
	Soak       State = "soak" // traffic too thin: lab result plus a 24-hour soak decide
)

// Plan is a rollout in progress.
type Plan struct {
	Steps []Step `json:"steps"`
	At    int    `json:"at"`
	State State  `json:"state"`
	Log   []string
}

// Apply records a final decision for the current step and says what the
// customer should do next.
func (p *Plan) Apply(d canary.Decision) string {
	if p.State == "" {
		p.State = Running
	}
	if p.State != Running || d.Action == canary.Continue {
		return ""
	}
	step := p.Steps[p.At].Name
	var next string
	switch d.Action {
	case canary.Rollback:
		p.State = RolledBack
		next = fmt.Sprintf("roll back %s: %s", step, d.Reason)
	case canary.Insufficient:
		p.State = Soak
		next = fmt.Sprintf("keep %s and soak 24 hours: %s", step, d.Reason)
	case canary.Promote:
		if p.At == len(p.Steps)-1 {
			p.State = Done
			next = fmt.Sprintf("rollout complete after %s", step)
		} else {
			p.At++
			next = fmt.Sprintf("promote: widen from %s to %s", step, p.Steps[p.At].Name)
		}
	}
	p.Log = append(p.Log, next)
	return next
}
