// Package sweep is the deadline-day tooling: re-probe every endpoint of
// every customer, compare with the previous run, and summarise by tenant.
package sweep

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/limit"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// ReadTargets reads a CSV of tenant,host (a header row is allowed). Names
// the address guard refuses are skipped and listed, not fatal: one bad row
// must not stop a deadline-day run.
func ReadTargets(r io.Reader) (targets []Target, skipped []string, err error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	recs, err := cr.ReadAll()
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	for i, rec := range recs {
		if len(rec) == 0 || (i == 0 && strings.EqualFold(strings.TrimSpace(rec[0]), "tenant")) {
			continue
		}
		if len(rec) < 2 {
			skipped = append(skipped, fmt.Sprintf("line %d: want tenant,host", i+1))
			continue
		}
		h, err := guard.NormalizeHost(rec[1])
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("line %d: %q: %v", i+1, rec[1], err))
			continue
		}
		t := Target{Tenant: strings.TrimSpace(rec[0]), Host: h}
		if seen[t.Tenant+"|"+t.Host] {
			continue
		}
		seen[t.Tenant+"|"+t.Host] = true
		targets = append(targets, t)
	}
	return targets, skipped, nil
}

// ReadPrevious reads a previous run's rows (JSON) into the index Run
// compares with.
func ReadPrevious(data []byte) (map[string]Row, error) {
	var rows []Row
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	prev := map[string]Row{}
	for _, r := range rows {
		prev[r.Tenant+"|"+r.Host] = r
	}
	return prev, nil
}

type Target struct {
	Tenant string
	Host   string
}

type Row struct {
	Tenant     string    `json:"tenant"`
	Host       string    `json:"host"`
	Verdict    string    `json:"verdict"`
	PQ         string    `json:"post_quantum"`
	Problem    string    `json:"problem,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
	DurationMS float64   `json:"duration_ms"`
	Previous   string    `json:"previous,omitempty"`
	Changed    bool      `json:"changed"`
}

type Checker interface {
	Check(ctx context.Context, host string) check.Report
}

type Summary struct {
	Targets   int                       `json:"targets"`
	Seconds   float64                   `json:"seconds"`
	ByVerdict map[string]int            `json:"by_verdict"`
	ByTenant  map[string]map[string]int `json:"by_tenant"`
	Changed   int                       `json:"changed"`
	Worsened  []Row                     `json:"worsened"`
}

var rank = map[string]int{"pass": 0, "pass-with-warning": 1, "at-risk": 2, "incomplete": 3, "fail": 4, "not-valid-now": 5, "no-result": 6}

// Run probes every target with at most parallel checks in flight. Each
// check keeps its own time budget; the sweep has none, because every target
// must be attempted.
func Run(ctx context.Context, c Checker, targets []Target, parallel int, previous map[string]Row) ([]Row, Summary) {
	start := time.Now()
	rows := make([]Row, len(targets))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t Target) {
			defer func() { <-sem; wg.Done() }()
			rep := c.Check(ctx, t.Host)
			verdict := rep.Verdict
			if verdict == "" {
				verdict = "no-result"
			}
			r := Row{Tenant: t.Tenant, Host: t.Host, Verdict: verdict, PQ: rep.PQ, Problem: rep.Problem,
				CheckedAt: rep.CheckedAt, DurationMS: rep.DurationMS}
			if p, ok := previous[t.Tenant+"|"+t.Host]; ok {
				r.Previous, r.Changed = p.Verdict, p.Verdict != r.Verdict
			}
			rows[i] = r
		}(i, t)
	}
	wg.Wait()
	s := Summary{Targets: len(targets), Seconds: time.Since(start).Seconds(), ByVerdict: map[string]int{}, ByTenant: map[string]map[string]int{}}
	for _, r := range rows {
		s.ByVerdict[r.Verdict]++
		if s.ByTenant[r.Tenant] == nil {
			s.ByTenant[r.Tenant] = map[string]int{}
		}
		s.ByTenant[r.Tenant][r.Verdict]++
		if r.Changed {
			s.Changed++
			pr, ok1 := rank[r.Previous]
			nr, ok2 := rank[r.Verdict]
			if ok1 && (!ok2 || nr > pr) {
				s.Worsened = append(s.Worsened, r)
			}
		}
	}
	sort.Slice(s.Worsened, func(i, j int) bool {
		return s.Worsened[i].Tenant+s.Worsened[i].Host < s.Worsened[j].Tenant+s.Worsened[j].Host
	})
	return rows, s
}

// WriteCSV writes rows for the per-tenant report.
func WriteCSV(w io.Writer, rows []Row) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"tenant", "host", "verdict", "previous", "changed", "post_quantum", "problem", "checked_at", "duration_ms"})
	for _, r := range rows {
		cw.Write([]string{r.Tenant, r.Host, r.Verdict, r.Previous, strconv.FormatBool(r.Changed), r.PQ, r.Problem,
			r.CheckedAt.Format(time.RFC3339), strconv.FormatFloat(r.DurationMS, 'f', 1, 64)})
	}
	cw.Flush()
	return cw.Error()
}

// NewChecker is the checker the sweep uses: the public self-check's, with a
// per-address budget ten times higher (600 handshakes a minute, bursts of
// 120), because these are the customers' own endpoints and they asked for
// the sweep. own is the network the probes leave from, refused as a target
// (the zero prefix when there is none to refuse).
func NewChecker(store *chain.Store, deadline time.Time, ipv6 bool, own netip.Prefix) *check.Checker {
	addrCheck := guard.Except(guard.Check, own)
	return &check.Checker{Resolver: net.DefaultResolver, AddrCheck: addrCheck, Port: 443, Store: store,
		Dialer: guard.Policy{Port: 443, Check: addrCheck}.Dialer(3 * time.Second), Offers: probe.DefaultOffers,
		PerFamily: 2, Parallel: 6, DNSTimeout: 2 * time.Second, HandshakeTimeout: 4 * time.Second,
		Now: time.Now, Deadline: deadline, IPv6: ipv6,
		PerTarget: limit.New(600, 120, 100000)}
}
