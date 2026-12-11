package lab

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"
)

// Rehearsal (S3.8). Every month, for every template and server version the
// lab supports, the lab applies the change, rolls it back, and checks that
// the rolled-back server behaves exactly like the baseline for every peer
// (V8), and that the candidate still passes V2, V3, V5 and V6. A template
// whose rehearsal fails is withdrawn until it is fixed.

// Stage is one server configuration: it starts and returns an address.
type Stage func(ctx context.Context) (addr string, stop func(), err error)

type Template struct {
	Name                          string
	Baseline, Candidate, Rollback Stage
	Budget                        Budget
}

type RehearsalReport struct {
	Template   string     `json:"template"`
	At         time.Time  `json:"at"`
	Properties []Property `json:"properties"`
	Pass       bool       `json:"pass"`
	Error      string     `json:"error,omitempty"`
}

func Rehearse(ctx context.Context, tpl Template, serverName string, peers []Peer, now time.Time) RehearsalReport {
	rep := RehearsalReport{Template: tpl.Name, At: now}
	roles := map[string]string{}
	var stops []func()
	defer func() {
		for _, s := range stops {
			s()
		}
	}()
	for role, st := range map[string]Stage{"baseline": tpl.Baseline, "candidate": tpl.Candidate, "rollback": tpl.Rollback} {
		addr, stop, err := st(ctx)
		if err != nil {
			rep.Error = fmt.Sprintf("%s: %v", role, err)
			return rep
		}
		roles[role] = addr
		stops = append(stops, stop)
	}
	m, err := Run(ctx, roles, serverName, peers)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Properties = Check(m, tpl.Budget, nil)
	rep.Pass = true
	for _, p := range rep.Properties {
		rep.Pass = rep.Pass && p.Pass
	}
	return rep
}

// GoTemplate is the Go-source template on a crypto/tls server: the
// candidate puts the hybrid first in CurvePreferences.
func GoTemplate(p *PKI, base []tls.CurveID) Template {
	stage := func(curves []tls.CurveID) Stage {
		return func(context.Context) (string, func(), error) { return GoServer(p, curves) }
	}
	return Template{Name: "kex/go-source@1", Baseline: stage(base), Candidate: stage(append([]tls.CurveID{tls.X25519MLKEM768}, base...)),
		Rollback: stage(base), Budget: Budget{ServerFirstFlightMax: 14600}}
}
