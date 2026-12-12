package controls

// Operating effectiveness for the SOC 2 Type II report (S5.10). A Type I
// report says the controls were designed and in place on one day; a Type
// II report says they operated through an observation period, which the
// auditor tests by sampling each control's population of occurrences. We
// test every occurrence ourselves each week, so an exception is found and
// handled when it happens rather than in fieldwork.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"time"
)

type Period struct{ From, To time.Time } // [From, To)

func (p Period) In(t time.Time) bool { return !t.Before(p.From) && t.Before(p.To) }

type Approval struct {
	By string
	At time.Time
}

// PR is a merged pull request to the default branch.
type PR struct {
	Number       int
	Author       string
	MergedAt     time.Time
	Approvals    []Approval
	ChecksPassed bool
}

// Deploy is a production deployment through a GitHub Environment.
type Deploy struct {
	ID         string
	By         string
	At         time.Time
	ApprovedBy string
	ApprovedAt time.Time
}

// Record is a periodic control performed and written down.
type Record struct {
	Kind string // "access-review", "restore-test"
	Done time.Time
	By   string
}

type Vuln struct {
	ID       string
	Severity string // critical, high, medium, low
	Opened   time.Time
	Closed   time.Time // zero if open
}

type Person struct {
	Name          string
	Start, End    time.Time // End zero if still employed
	Training      time.Time
	AccessRemoved time.Time
}

// SupportSession is one access by the company's staff to a tenant's
// data, from the company's own access logs (Stage 6).
type SupportSession struct {
	ID     string
	Tenant string
	Person string
	At     time.Time
}

// SupportEvent is a support.access record in a tenant's audit log.
type SupportEvent struct {
	Tenant string
	Person string
	Ticket string
	At     time.Time
}

// SupportWindow is how far a session may start from its audit record:
// the record is written when access is granted, before the session.
const SupportWindow = time.Hour

// Population is everything exported for the period.
type Population struct {
	PRs      []PR
	Deploys  []Deploy
	Records  []Record
	Vulns    []Vuln
	HeadDays map[string]bool // days (YYYY-MM-DD) with a signed evidence head
	People   []Person
	// Stage 6.
	Support       []SupportSession
	SupportEvents []SupportEvent
}

// FixDays is the vulnerability fix commitment by severity.
var FixDays = map[string]int{"critical": 7, "high": 30, "medium": 90, "low": 180}

// Outcome is one control's result over the period.
type Outcome struct {
	Control    string
	Frequency  string
	Population int
	Exceptions []string
	Sample     []string
}

// SampleSize is a planning assumption for how many occurrences an auditor
// tests at each frequency; the auditor sets the real numbers.
var SampleSize = map[string]int{"annual": 1, "quarterly": 2, "monthly": 2, "weekly": 5, "daily": 25, "per-event": 25}

// Sample picks n items deterministically from ids: the same seed and
// population give the same sample in any order, and nobody can choose it.
func Sample(ids []string, n int, seed string) []string {
	type h struct{ id, k string }
	var hs []h
	for _, id := range ids {
		s := sha256.Sum256([]byte(seed + "\x00" + id))
		hs = append(hs, h{id, hex.EncodeToString(s[:])})
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i].k < hs[j].k })
	if n > len(hs) {
		n = len(hs)
	}
	out := make([]string, 0, n)
	for _, x := range hs[:n] {
		out = append(out, x.id)
	}
	sort.Strings(out)
	return out
}

func quarters(p Period) []Period {
	var qs []Period
	for t := p.From; t.Before(p.To); {
		q := time.Date(t.Year(), time.Month((int(t.Month())-1)/3*3+4), 1, 0, 0, 0, 0, time.UTC)
		end := q
		if end.After(p.To) {
			end = p.To
		}
		qs = append(qs, Period{t, end})
		t = end
	}
	return qs
}

// Operate tests every control with an occurrence population.
func Operate(p Period, pop Population, seed string) []Outcome {
	var out []Outcome
	finish := func(o Outcome, ids []string) {
		o.Population = len(ids)
		o.Sample = Sample(ids, SampleSize[o.Frequency], seed+"|"+o.Control)
		out = append(out, o)
	}

	// CHG-1a: reviewed before merge by someone other than the author, CI green.
	o := Outcome{Control: "CHG-1a", Frequency: "per-event"}
	var ids []string
	for _, pr := range pop.PRs {
		if !p.In(pr.MergedAt) {
			continue
		}
		id := fmt.Sprintf("PR#%d", pr.Number)
		ids = append(ids, id)
		ok := false
		for _, a := range pr.Approvals {
			if a.By != pr.Author && a.At.Before(pr.MergedAt) {
				ok = true
			}
		}
		if !ok {
			o.Exceptions = append(o.Exceptions, id+": no approval by another person before merge")
		}
		if !pr.ChecksPassed {
			o.Exceptions = append(o.Exceptions, id+": merged with failing checks")
		}
	}
	finish(o, ids)

	// CHG-1b: production deploys approved by someone other than the deployer.
	o, ids = Outcome{Control: "CHG-1b", Frequency: "per-event"}, nil
	for _, d := range pop.Deploys {
		if !p.In(d.At) {
			continue
		}
		ids = append(ids, d.ID)
		if d.ApprovedBy == "" || d.ApprovedBy == d.By || d.ApprovedAt.After(d.At) {
			o.Exceptions = append(o.Exceptions, d.ID+": not approved by a second person before deploying")
		}
	}
	finish(o, ids)

	// ACC-1 and BAK-2: once in every calendar quarter of the period.
	for _, c := range []struct{ control, kind string }{{"ACC-1", "access-review"}, {"BAK-2", "restore-test"}} {
		o, ids = Outcome{Control: c.control, Frequency: "quarterly"}, nil
		for _, q := range quarters(p) {
			id := fmt.Sprintf("%s %d-Q%d", c.kind, q.From.Year(), (int(q.From.Month())+2)/3)
			ids = append(ids, id)
			found := false
			for _, r := range pop.Records {
				if r.Kind == c.kind && q.In(r.Done) {
					found = true
				}
			}
			if !found {
				o.Exceptions = append(o.Exceptions, id+": not performed")
			}
		}
		finish(o, ids)
	}

	// VUL-1: fixed within the commitment, or still inside it at period end.
	o, ids = Outcome{Control: "VUL-1", Frequency: "per-event"}, nil
	for _, v := range pop.Vulns {
		if !p.In(v.Opened) {
			continue
		}
		ids = append(ids, v.ID)
		due := v.Opened.AddDate(0, 0, FixDays[v.Severity])
		end := v.Closed
		if end.IsZero() {
			end = p.To
		}
		if end.After(due) {
			o.Exceptions = append(o.Exceptions, fmt.Sprintf("%s (%s): fixed after %.0f days, commitment %d", v.ID, v.Severity, end.Sub(v.Opened).Hours()/24, FixDays[v.Severity]))
		}
	}
	finish(o, ids)

	// EVD-1: a signed evidence head for every day.
	o, ids = Outcome{Control: "EVD-1", Frequency: "daily"}, nil
	for d := p.From; d.Before(p.To); d = d.AddDate(0, 0, 1) {
		day := d.Format("2006-01-02")
		ids = append(ids, day)
		if !pop.HeadDays[day] {
			o.Exceptions = append(o.Exceptions, day+": no signed head")
		}
	}
	finish(o, ids)

	// PEO-1 and ACC-2: joiners trained within 30 days; leavers' access gone
	// within one day.
	o, ids = Outcome{Control: "PEO-1", Frequency: "per-event"}, nil
	o2, ids2 := Outcome{Control: "ACC-2", Frequency: "per-event"}, []string(nil)
	for _, m := range pop.People {
		if p.In(m.Start) {
			ids = append(ids, "joiner "+m.Name)
			if m.Training.IsZero() || m.Training.Sub(m.Start) > 30*24*time.Hour {
				o.Exceptions = append(o.Exceptions, "joiner "+m.Name+": security training not done within 30 days")
			}
		}
		if !m.End.IsZero() && p.In(m.End) {
			ids2 = append(ids2, "leaver "+m.Name)
			if m.AccessRemoved.IsZero() || m.AccessRemoved.Sub(m.End) > 24*time.Hour {
				o2.Exceptions = append(o2.Exceptions, "leaver "+m.Name+": access not removed within one day")
			}
		}
	}
	finish(o, ids)
	finish(o2, ids2)

	// SUP-1 (Stage 6): every support session has its support.access event
	// in that tenant's audit log, by the same person, with a ticket, made
	// no more than SupportWindow before the session started.
	o, ids = Outcome{Control: "SUP-1", Frequency: "per-event"}, nil
	for _, ss := range pop.Support {
		if !p.In(ss.At) {
			continue
		}
		ids = append(ids, ss.ID)
		found := false
		for _, e := range pop.SupportEvents {
			if e.Tenant == ss.Tenant && e.Person == ss.Person && e.Ticket != "" && !e.At.After(ss.At) && ss.At.Sub(e.At) <= SupportWindow {
				found = true
				break
			}
		}
		if !found {
			o.Exceptions = append(o.Exceptions, fmt.Sprintf("support session %s (%s, tenant %s, %s): no support.access event with a ticket",
				ss.ID, ss.Person, ss.Tenant, ss.At.UTC().Format("2006-01-02 15:04")))
		}
	}
	finish(o, ids)
	return out
}
