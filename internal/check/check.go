// Package check runs one self-check: resolve, probe every allowed address
// with every offer, and classify each distinct served chain.
package check

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/limit"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

type Checker struct {
	Resolver         guard.Resolver
	Dialer           probe.Dialer
	AddrCheck        func(netip.Addr) error
	Port             uint16
	Store            *chain.Store
	Offers           []probe.Offer
	PerFamily        int            // addresses probed per family (2)
	DNSTimeout       time.Duration  // 2 s
	HandshakeTimeout time.Duration  // 4 s, including connect
	Parallel         int            // handshakes in flight per check (6)
	PerTarget        *limit.Limiter // handshakes per target address, across all names (optional)
	IPv6             bool           // probe IPv6 addresses; false in Stage 0 (IPv4-only NAT egress)
	Now              func() time.Time
	Deadline         time.Time // 2027-03-15T00:00:00Z
}

// Report is the result of one check. Field order is the JSON order: the
// verdict comes first, so that a reader of only the first few kilobytes (the
// uptime health check reads 5,120 bytes) sees it.
type Report struct {
	Host       string           `json:"host"`
	Verdict    string           `json:"verdict"`
	PQ         string           `json:"post_quantum"` // yes, no, mixed or unknown, from the browser offer
	Problem    string           `json:"problem,omitempty"`
	Consistent bool             `json:"consistent"` // every address served the same chain and group
	CheckedAt  time.Time        `json:"checked_at"`
	DurationMS float64          `json:"duration_ms"`
	Deadline   time.Time        `json:"deadline"` // the enforcement date the verdict was decided against
	RootStore  string           `json:"root_store"`
	Addresses  []netip.Addr     `json:"addresses"`
	Refused    []netip.Addr     `json:"refused_addresses,omitempty"`
	NotProbed  []netip.Addr     `json:"not_probed,omitempty"` // IPv6 while egress is IPv4-only
	Chains     []chain.Analysis `json:"chains"`
	Results    []probe.Result   `json:"handshakes"`
}

func (c *Checker) Check(ctx context.Context, host string) (rep Report) {
	start := c.Now()
	rep = Report{Host: host, CheckedAt: start.UTC(), PQ: "unknown", Deadline: c.Deadline.UTC(),
		RootStore: c.Store.Name + " version " + itoa(c.Store.Version)}
	defer func() { rep.DurationMS = float64(c.Now().Sub(start).Microseconds()) / 1000 }()

	dctx, cancel := context.WithTimeout(ctx, c.DNSTimeout)
	addrs, refused, err := guard.Resolve(dctx, c.Resolver, c.AddrCheck, host, c.PerFamily)
	cancel()
	if !c.IPv6 {
		var v4 []netip.Addr
		for _, a := range addrs {
			if a.Is4() {
				v4 = append(v4, a)
			} else {
				rep.NotProbed = append(rep.NotProbed, a)
			}
		}
		addrs = v4
	}
	rep.Addresses, rep.Refused = addrs, refused
	switch {
	case err != nil:
		rep.Problem = "the name did not resolve: " + dnsProblem(err)
		return rep
	case len(addrs) == 0 && len(rep.NotProbed) > 0:
		rep.Problem = "the name has only IPv6 addresses, which this version does not probe"
		return rep
	case len(addrs) == 0:
		rep.Problem = "the name has no public address this service may probe"
		return rep
	}

	type job struct {
		i    int
		addr netip.Addr
		o    probe.Offer
	}
	var jobs []job
	for _, a := range addrs {
		for _, o := range c.Offers {
			jobs = append(jobs, job{len(jobs), a, o})
		}
	}
	rep.Results = make([]probe.Result, len(jobs))
	sem := make(chan struct{}, c.Parallel)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer func() { <-sem; wg.Done() }()
			if c.PerTarget != nil {
				if ok, _ := c.PerTarget.Allow(j.addr.String()); !ok {
					rep.Results[j.i] = probe.Result{Offer: j.o.Name, Addr: netip.AddrPortFrom(j.addr, c.Port),
						ErrKind: "rate-limited", Err: "this address was probed too often in the last minute"}
					return
				}
			}
			hctx, cancel := context.WithTimeout(ctx, c.HandshakeTimeout)
			defer cancel()
			rep.Results[j.i] = probe.Probe(hctx, c.Dialer, host, netip.AddrPortFrom(j.addr, c.Port), j.o)
		}(j)
	}
	wg.Wait()

	seen := map[[32]byte]bool{}
	worst := chain.Verdict(-1)
	var pq, classical int
	browserGroups := map[uint16]bool{}
	for _, r := range rep.Results {
		if r.ErrKind != "" {
			continue
		}
		if r.Offer == probe.Browser.Name {
			browserGroups[r.Group] = true
			if r.PQ {
				pq++
			} else {
				classical++
			}
		}
		fp := chain.Fingerprint(r.Chain)
		if len(r.Chain) == 0 || seen[fp] {
			continue
		}
		seen[fp] = true
		a := c.Store.Analyze(host, r.Chain, c.Now(), c.Deadline)
		rep.Chains = append(rep.Chains, a)
		if a.Verdict > worst {
			worst = a.Verdict
		}
	}
	sort.Slice(rep.Chains, func(i, j int) bool { return rep.Chains[i].Verdict > rep.Chains[j].Verdict })
	if worst < 0 {
		rep.Problem = "no TLS handshake completed on port 443"
		return rep
	}
	rep.Verdict = worst.String()
	switch {
	case pq > 0 && classical == 0:
		rep.PQ = "yes"
	case pq == 0 && classical > 0:
		rep.PQ = "no"
	case pq > 0:
		rep.PQ = "mixed"
	}
	rep.Consistent = len(seen) == 1 && len(browserGroups) <= 1
	return rep
}

// dnsProblem describes a lookup failure without the resolver's own address,
// which net.DNSError includes and which belongs to our VPC.
func dnsProblem(err error) string {
	var de *net.DNSError
	switch {
	case errors.As(err, &de) && de.IsNotFound:
		return "no such host"
	case errors.As(err, &de) && de.IsTimeout, errors.Is(err, context.DeadlineExceeded):
		return "the lookup timed out"
	case errors.As(err, &de) && de.IsTemporary:
		return "the lookup failed temporarily; try again"
	}
	return "the lookup failed"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
