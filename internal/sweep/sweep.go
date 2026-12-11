// Package sweep is the deadline-day tooling: re-probe every endpoint of
// every customer, compare with the previous run, and summarise by tenant.
package sweep

import (
	"context"
	"encoding/csv"
	"io"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/check"
)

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

var rank = map[string]int{"pass": 0, "pass-with-warning": 1, "at-risk": 2, "incomplete": 3, "fail": 4, "not-valid-now": 5, "": 6}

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
