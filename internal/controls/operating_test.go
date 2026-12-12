package controls

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

var period = Period{time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC), time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)}

// population builds six months of a four-person company's activity.
func population() Population {
	people := []string{"A", "B", "C", "D"}
	var pop Population
	pop.HeadDays = map[string]bool{}
	n := 0
	for d := period.From; d.Before(period.To); d = d.AddDate(0, 0, 1) {
		pop.HeadDays[d.Format("2006-01-02")] = true
		if d.Weekday() == time.Saturday || d.Weekday() == time.Sunday {
			continue
		}
		for k := 0; k < 3; k++ { // three merges a working day
			n++
			author := people[n%4]
			reviewer := people[(n+1)%4]
			at := d.Add(time.Duration(10+2*k) * time.Hour)
			pop.PRs = append(pop.PRs, PR{n, author, at, []Approval{{reviewer, at.Add(-time.Hour)}}, true})
		}
		if d.Weekday() == time.Tuesday || d.Weekday() == time.Thursday {
			at := d.Add(15 * time.Hour)
			pop.Deploys = append(pop.Deploys, Deploy{"deploy-" + d.Format("0102"), "B", at, "A", at.Add(-10 * time.Minute)})
		}
	}
	for _, m := range []time.Month{8, 11} {
		pop.Records = append(pop.Records, Record{"access-review", time.Date(2027, m, 12, 0, 0, 0, 0, time.UTC), "B"},
			Record{"restore-test", time.Date(2027, m, 19, 0, 0, 0, 0, time.UTC), "B"})
	}
	for i, sev := range []string{"high", "medium", "critical", "low", "high"} {
		o := time.Date(2027, time.Month(7+i), 3, 0, 0, 0, 0, time.UTC)
		pop.Vulns = append(pop.Vulns, Vuln{fmt.Sprintf("GO-2027-%04d", 3000+i), sev, o, o.AddDate(0, 0, FixDays[sev]/2)})
	}
	pop.People = []Person{{Name: "D", Start: time.Date(2027, 7, 6, 0, 0, 0, 0, time.UTC), Training: time.Date(2027, 7, 20, 0, 0, 0, 0, time.UTC)}}
	// Twelve support sessions, each granted through the tool that records
	// support.access in the tenant's log a few minutes before.
	for i := 0; i < 12; i++ {
		at := time.Date(2027, time.Month(7+i/2), 4+2*i, 14, 0, 0, 0, time.UTC)
		tenant := fmt.Sprintf("t-%d", i%3)
		pop.Support = append(pop.Support, SupportSession{fmt.Sprintf("sess-%02d", i), tenant, "B", at})
		pop.SupportEvents = append(pop.SupportEvents, SupportEvent{tenant, "B", fmt.Sprintf("SUP-%d", 1000+i), at.Add(-5 * time.Minute)})
	}
	return pop
}

func exceptions(out []Outcome) (all []string) {
	for _, o := range out {
		all = append(all, o.Exceptions...)
	}
	return
}

func TestOperatingEffectiveness(t *testing.T) {
	clean := Operate(period, population(), "auditor-seed-2028")
	if ex := exceptions(clean); len(ex) != 0 {
		t.Fatal(ex)
	}
	for _, o := range clean {
		t.Logf("%-7s %-10s population %4d  sample %d %v", o.Control, o.Frequency, o.Population, len(o.Sample), head(o.Sample, 3))
	}
	// Same seed, same sample, whatever the order; another seed, another sample.
	again := Operate(period, population(), "auditor-seed-2028")
	if !reflect.DeepEqual(clean, again) {
		t.Fatal("sampling not deterministic")
	}
	if reflect.DeepEqual(clean[0].Sample, Operate(period, population(), "other")[0].Sample) {
		t.Fatal("seed ignored")
	}

	// Eight injected faults, each found exactly once.
	pop := population()
	pop.PRs[40].Approvals = []Approval{{pop.PRs[40].Author, pop.PRs[40].MergedAt.Add(-time.Hour)}}
	pop.PRs[41].Approvals[0].At = pop.PRs[41].MergedAt.Add(time.Hour)
	pop.Deploys[10].ApprovedBy = pop.Deploys[10].By
	pop.Records = pop.Records[:3] // the November restore test is missing
	pop.Vulns[2].Closed = pop.Vulns[2].Opened.AddDate(0, 0, 9)
	delete(pop.HeadDays, "2027-10-17")
	pop.People = append(pop.People, Person{Name: "E", Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		End: time.Date(2027, 9, 30, 17, 0, 0, 0, time.UTC), AccessRemoved: time.Date(2027, 10, 3, 9, 0, 0, 0, time.UTC)})
	pop.SupportEvents[7].Tenant = "t-other" // recorded in the wrong tenant's log: the session's own tenant has nothing
	ex := exceptions(Operate(period, pop, "auditor-seed-2028"))
	for _, e := range ex {
		t.Logf("exception: %s", e)
	}
	want := []string{"PR#41: no approval", "PR#42: no approval", "deploy-", "restore-test 2027-Q4", "(critical): fixed after 9 days", "2027-10-17", "leaver E", "sess-07"}
	if len(ex) != len(want) {
		t.Fatalf("%d exceptions, want %d", len(ex), len(want))
	}
	for i, w := range want {
		if !strings.Contains(ex[i], w) {
			t.Errorf("exception %d %q does not mention %q", i, ex[i], w)
		}
	}
}

func head(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func TestCatalogueCoversOperatingControls(t *testing.T) {
	known := map[string]bool{}
	for _, c := range Catalogue {
		known[c.ID] = true
	}
	for _, o := range Operate(period, population(), "x") {
		id := strings.TrimRight(o.Control, "ab")
		if !known[id] {
			t.Errorf("operating test %s has no catalogue entry", o.Control)
		}
	}
}
