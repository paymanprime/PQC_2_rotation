package lab

import (
	"context"
	"fmt"
	"slices"

	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// Outcome is one peer against one server.
type Outcome struct {
	Peer   string     `json:"peer"`
	Result PeerResult `json:"result"`
	Wire   Recording  `json:"wire"`
}

// Matrix is every peer against every role (baseline, candidate, rollback).
type Matrix map[string][]Outcome

// Budget bounds V6.
type Budget struct {
	HelloRetryMax        int // for peers that send a hybrid key share
	ServerFirstFlightMax int // bytes; 0 = no limit
}

// Run connects every peer to every role through a recorder.
func Run(ctx context.Context, roles map[string]string, serverName string, peers []Peer) (Matrix, error) {
	m := Matrix{}
	for _, role := range []string{"baseline", "candidate", "rollback"} {
		addr, ok := roles[role]
		if !ok {
			continue
		}
		rec, err := NewRecorder(addr)
		if err != nil {
			return nil, err
		}
		for _, p := range peers {
			rec.Arm(ctx)
			res := p.Connect(ctx, rec.Addr(), serverName)
			m[role] = append(m[role], Outcome{Peer: p.Name(), Result: res, Wire: rec.Wait()})
		}
		rec.Close()
	}
	return m, nil
}

// Property is one checked statement with the peers that broke it.
type Property struct {
	ID       string   `json:"id"`
	Pass     bool     `json:"pass"`
	Detail   string   `json:"detail"`
	Failures []string `json:"failures,omitempty"`
}

func pq(gs []uint16) bool {
	return slices.ContainsFunc(gs, probe.PostQuantum)
}

// Check evaluates V2, V3, V5, V6 and V8 over a matrix.
func Check(m Matrix, b Budget, dropped []string) []Property {
	base, cand, back := m["baseline"], m["candidate"], m["rollback"]
	v2 := Property{ID: "V2 negotiates the target"}
	v3 := Property{ID: "V3 preserves compatibility"}
	v5 := Property{ID: "V5 changes nothing else"}
	v6 := Property{ID: "V6 stays within budget"}
	capable := 0
	for i, c := range cand {
		p := c.Peer
		if pq(c.Wire.Offered) {
			capable++
			if !c.Result.OK || !probe.PostQuantum(c.Wire.Group) {
				v2.Failures = append(v2.Failures, fmt.Sprintf("%s: negotiated %s", p, probe.GroupName(c.Wire.Group)))
			}
			if c.Wire.HRR && pq(c.Wire.KeyShares) && c.Wire.ClientHellos-1 > b.HelloRetryMax {
				v6.Failures = append(v6.Failures, p+": HelloRetryRequest although it sent a hybrid key share")
			}
		}
		if i < len(base) && base[i].Result.OK && !c.Result.OK && !slices.Contains(dropped, p) {
			v3.Failures = append(v3.Failures, fmt.Sprintf("%s: connected to the baseline, not to the candidate (%s)", p, c.Result.Error))
		}
		if i < len(base) && base[i].Result.OK && c.Result.OK {
			x, y := base[i].Result, c.Result
			if x.Version != y.Version || x.Cipher != y.Cipher || x.ALPN != y.ALPN || x.Chain != y.Chain || x.OCSP != y.OCSP {
				v5.Failures = append(v5.Failures, fmt.Sprintf("%s: %s %s %s -> %s %s %s", p, x.Version, x.Cipher, x.ALPN, y.Version, y.Cipher, y.ALPN))
			}
			if c.Wire.HRR && !base[i].Wire.HRR {
				v6.Failures = append(v6.Failures, p+": new HelloRetryRequest compared with the baseline")
			}
		}
		if b.ServerFirstFlightMax > 0 && c.Wire.FirstFlightBytes > b.ServerFirstFlightMax {
			v6.Failures = append(v6.Failures, fmt.Sprintf("%s: server first flight %d bytes", p, c.Wire.FirstFlightBytes))
		}
	}
	v8 := Property{ID: "V8 rolls back exactly"}
	for i, r := range back {
		if i < len(base) && (r.Result.OK != base[i].Result.OK || r.Wire.Group != base[i].Wire.Group || r.Result.Cipher != base[i].Result.Cipher) {
			v8.Failures = append(v8.Failures, fmt.Sprintf("%s: %s after rollback, %s before", r.Peer, probe.GroupName(r.Wire.Group), probe.GroupName(base[i].Wire.Group)))
		}
	}
	out := []Property{v2, v3, v5, v6}
	if len(back) > 0 {
		out = append(out, v8)
	}
	for i := range out {
		out[i].Pass = len(out[i].Failures) == 0
		switch {
		case out[i].Pass && out[i].ID == v2.ID:
			out[i].Detail = fmt.Sprintf("%d of %d hybrid-capable peers negotiated a hybrid group", capable, capable)
			if capable == 0 {
				out[i].Pass, out[i].Detail = false, "no peer offered a hybrid group: the matrix cannot show V2"
			}
		case out[i].Pass:
			out[i].Detail = "all peers"
		default:
			out[i].Detail = fmt.Sprintf("%d peers fail", len(out[i].Failures))
		}
	}
	return out
}
