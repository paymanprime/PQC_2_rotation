package lab

import (
	"context"
	"fmt"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// TLSAttacks are the V4 attacks on TLS, in the order they run.
var TLSAttacks = []TLSMode{StripHybrid, StripShare, StripVersions, DropLarge}

// V4TLS runs every peer through each attack of the intermediary in front
// of a server (a template's candidate), after a control connection through
// the same intermediary with no rewrite. A peer that negotiates a hybrid
// group in the control and then connects without one under an attack has
// been downgraded silently: V4 fails and names it. A refused connection
// is the protocol doing its job, and an attack that changes nothing (a
// classical peer has no hybrid to strip) is not counted against anyone.
func V4TLS(ctx context.Context, upstream, serverName string, peers []Peer) ([]V4Outcome, Property) {
	v4 := Property{ID: "V4 resists downgrade"}
	var all []V4Outcome
	applied, hybrid := 0, 0
	through := func(p Peer, mode TLSMode) (V4Outcome, error) {
		tp, err := NewTLSTamper(upstream, mode)
		if err != nil {
			return V4Outcome{}, err
		}
		defer tp.Close()
		r := p.Connect(ctx, tp.Addr(), serverName)
		f := tp.LastServerFlight()
		o := V4Outcome{Peer: p.Name(), Attack: "control", OK: r.OK, Error: r.Error, Applied: tp.Rewrites() > 0}
		if mode != 0 {
			o.Attack = mode.String()
		}
		if r.OK {
			o.Group, o.Hybrid = probe.GroupName(f.Group), probe.PostQuantum(f.Group)
		}
		return o, nil
	}
	for _, p := range peers {
		control, err := through(p, 0)
		if err != nil {
			v4.Failures = append(v4.Failures, "intermediary: "+err.Error())
			continue
		}
		all = append(all, control)
		if control.Hybrid {
			hybrid++
		}
		for _, m := range TLSAttacks {
			o, err := through(p, m)
			if err != nil {
				v4.Failures = append(v4.Failures, "intermediary: "+err.Error())
				continue
			}
			if o.Applied || m == DropLarge && control.Hybrid {
				applied++
			}
			o.Silent = control.Hybrid && o.OK && !o.Hybrid
			if o.Silent {
				v4.Failures = append(v4.Failures, fmt.Sprintf("%s: under %q connected with %s, not the hybrid it negotiates directly", p.Name(), m, o.Group))
			}
			all = append(all, o)
		}
	}
	v4.Pass = len(v4.Failures) == 0
	switch {
	case !v4.Pass:
		v4.Detail = plural(len(v4.Failures), "silent downgrade")
	case hybrid == 0:
		v4.Pass, v4.Detail = false, "no peer negotiated a hybrid group through the intermediary: nothing to downgrade, so V4 shows nothing"
	default:
		v4.Detail = fmt.Sprintf("%s on %s: each refused or kept the hybrid", plural(applied, "attack"), plural(hybrid, "hybrid peer"))
	}
	return all, v4
}

// sshPQMethod reports whether an SSH key-exchange method is post-quantum
// (a hybrid with ML-KEM or NTRU Prime).
func sshPQMethod(method string) bool {
	return strings.Contains(method, "sntrup") || strings.Contains(method, "mlkem")
}

// V4SSH strips the post-quantum methods from each peer's KEXINIT in front
// of an sshd (a template's candidate). The exchange hash covers both
// KEXINITs, so a correct pair of implementations disagrees and the
// connection closes; a peer that connects classically after the strip has
// been downgraded.
func V4SSH(ctx context.Context, upstream string, peers []SSHPeer) ([]V4Outcome, Property) {
	v4 := Property{ID: "V4 resists downgrade"}
	var all []V4Outcome
	pqPeers := 0
	for _, p := range peers {
		for _, attack := range []string{"control", "strip post-quantum"} {
			strip := func(string) bool { return false }
			if attack != "control" {
				strip = sshPQMethod
			}
			tp, err := NewSSHTamper(upstream, strip)
			if err != nil {
				v4.Failures = append(v4.Failures, "intermediary: "+err.Error())
				continue
			}
			r := p.Connect(ctx, tp.Addr())
			o := V4Outcome{Peer: p.Label, Attack: attack, OK: r.OK, Group: r.Kex, Hybrid: sshPQMethod(r.Kex), Error: r.Err, Applied: tp.Rewrites() > 0}
			tp.Close()
			if attack == "control" {
				if o.Hybrid {
					pqPeers++
				}
			} else if o.Applied && o.OK && !o.Hybrid {
				o.Silent = true
				v4.Failures = append(v4.Failures, fmt.Sprintf("%s: connected with %s after its post-quantum methods were stripped", p.Label, r.Kex))
			}
			all = append(all, o)
		}
	}
	v4.Pass = len(v4.Failures) == 0
	switch {
	case !v4.Pass:
		v4.Detail = plural(len(v4.Failures), "silent downgrade")
	case pqPeers == 0:
		v4.Pass, v4.Detail = false, "no peer negotiated a post-quantum method through the intermediary"
	default:
		v4.Detail = plural(pqPeers, "post-quantum peer") + ": each refused with its methods stripped"
	}
	return all, v4
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
