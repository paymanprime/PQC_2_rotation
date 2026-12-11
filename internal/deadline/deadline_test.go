package deadline

import (
	"math/rand"
	"testing"
	"time"
)

func date(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t
}

var chromeD = date("2027-03-15")

// The three rows of the build plan's deadline table.
func TestBuildPlanRows(t *testing.T) {
	cases := []struct {
		name  string
		d     time.Time
		v, r  time.Duration
		wantL string
	}{
		{"ACME 90 d renewed 30 d before, Chrome", chromeD, 90 * Day, 30 * Day, "2027-01-14"},
		{"ACME 90 d renewed 30 d before, CA revokes 3 March", date("2027-03-03"), 90 * Day, 30 * Day, "2027-01-02"},
		{"ACM 198 d renewed 45 d before", chromeD, 198 * Day, 45 * Day, "2026-10-13"},
	}
	for _, c := range cases {
		if got := LastSafeIssue(c.d, c.v, c.r).Format("2006-01-02"); got != c.wantL {
			t.Errorf("%s: L = %s, want %s", c.name, got, c.wantL)
		}
	}
	// ACM: an affected certificate expiring on or after 29 April is still in
	// service on 15 March; one expiring the day before is not.
	if !StillServedAt(date("2027-04-29"), chromeD, 45*Day) || StillServedAt(date("2027-04-28"), chromeD, 45*Day) {
		t.Error("ACM 29 April boundary")
	}
}

func TestPolicies(t *testing.T) {
	cases := []struct {
		p    Policy
		v    time.Duration
		want time.Duration
	}{
		{CertbotFixed, 90 * Day, 30 * Day},
		{CertbotV4, 90 * Day, 30 * Day},
		{CertbotV4, 6 * Day, 3 * Day}, // half the lifetime under 10 days
		{AcmeSh, 90 * Day, 30 * Day},
		{AcmeSh, 45 * Day, 0}, // renews at expiry: acme.sh's default does not fit 45-day certificates
		{CertManager, 90 * Day, 30 * Day},
		{Caddy, 198 * Day, 66 * Day},
		{ACM, 198 * Day, 45 * Day},
		{CertbotFixed, 7 * Day, 7 * Day}, // never more than the lifetime
	}
	for _, c := range cases {
		if got := c.p.RenewBefore(c.v); got != c.want {
			t.Errorf("%s, V=%s: r=%s, want %s", c.p.Source, Days(c.v), Days(got), Days(c.want))
		}
	}
}

func TestAssessExamples(t *testing.T) {
	now := date("2026-12-17")
	// A 90-day certificate issued on 1 December renews on 30 January (30 days
	// before expiry). That certificate lasts until its own renewal on 31
	// March, after D, so it is the one in service on 15 March: the fix must
	// be in place before 30 January. (30 January is after L = 14 January.)
	a := Assess(date("2026-12-01"), date("2027-03-01"), CertbotFixed, chromeD, now, 7*Day)
	if a.Action != FixBeforeRenewal || a.DueBy.Format("2006-01-02") != "2027-01-30" {
		t.Fatalf("certbot issued 1 Dec: %+v", a)
	}
	// Issued 1 February: first renewal 2 April, after D: force replacement.
	a = Assess(date("2027-02-01"), date("2027-05-02"), CertbotFixed, chromeD, now, 7*Day)
	if a.Action != ForceReplace || a.DueBy.Format("2006-01-02") != "2027-03-08" {
		t.Fatalf("certbot issued 1 Feb: %+v", a)
	}
	// ACM certificate expiring 20 April: renewed 6 March, before D, and that
	// renewal is in the future, so a config change before 6 March suffices.
	a = Assess(date("2026-10-04"), date("2027-04-20"), ACM, chromeD, now, 7*Day)
	if a.Action != FixBeforeRenewal || a.DueBy.Format("2006-01-02") != "2027-03-06" {
		t.Fatalf("ACM to 20 April: %+v", a)
	}
	// Imported certificate: always a forced replacement.
	if a = Assess(date("2026-06-01"), date("2027-06-01"), None, chromeD, now, 7*Day); a.Action != ForceReplace {
		t.Fatalf("manual: %+v", a)
	}
}

// simulate walks renewals one by one, the way a client does: renewal i
// lands late(i) after its renewal point, and the next renewal point is
// counted from the actual issuance. It returns the index of the issuance in
// service at d (-1 for the current certificate) and its time.
func simulate(notBefore, notAfter time.Time, p Policy, d time.Time, late func(int) time.Duration) (int, time.Time) {
	v := notAfter.Sub(notBefore)
	r := p.RenewBefore(v)
	issue := notAfter.Add(-r).Add(late(0))
	if issue.After(d) {
		return -1, notBefore
	}
	for k := 0; ; k++ {
		next := issue.Add(v - r).Add(late(k + 1))
		if next.After(d) {
			return k, issue
		}
		issue = next
	}
}

// TestAssessMatchesSimulation checks the closed form against step-by-step
// simulation on random certificates, policies, deadlines and renewal
// delays. Safety: in every simulated run the certificate in service at D was
// issued no earlier than DueBy, and Assess never calls the current
// certificate safe when it can be in service at D. Tightness: when every
// renewal is as late as the check interval allows, the certificate in
// service at D is exactly the one Assess dated. Invariant: that certificate
// was issued in (L - Check, D].
func TestAssessMatchesSimulation(t *testing.T) {
	rng := rand.New(rand.NewSource(2027))
	policies := []Policy{CertbotFixed, CertbotV4, AcmeSh, Lego, CertManager, Caddy, Traefik, ACM}
	base := date("2026-06-01")
	cases, forced := 0, 0
	for i := 0; cases < 200000; i++ {
		p := policies[rng.Intn(len(policies))]
		v := time.Duration(10+rng.Intn(390)) * Day
		if p.Kind == AfterIssue && v <= p.After {
			v = p.After + time.Duration(1+rng.Intn(60))*Day
		}
		nb := base.Add(time.Duration(rng.Int63n(int64(300 * Day))))
		na := nb.Add(v)
		d := base.Add(time.Duration(rng.Int63n(int64(500 * Day))))
		if !na.After(d.Add(-400 * Day)) {
			continue
		}
		cases++
		a := Assess(nb, na, p, d, time.Time{}, 0)
		r := p.RenewBefore(v)
		period := v - r
		zero := func(int) time.Duration { return 0 }
		maxLate := func(int) time.Duration { return p.Check - 1 }
		random := func(int) time.Duration { return time.Duration(rng.Int63n(int64(p.Check))) }
		if a.InServiceAtD.IsZero() { // Assess says the current certificate may be in service
			forced++
			if period <= 0 {
				continue // a policy that renews before issuance; Assess forces, simulation is meaningless
			}
			if k, _ := simulate(nb, na, p, d, maxLate); k != -1 && !na.Add(-r).Add(p.Check).Before(d) {
				continue // conservative boundary: the window touches D
			} else if k != -1 {
				t.Fatalf("case %d (%s): forced, but even the latest renewal replaces the certificate before D", i, p.Source)
			}
			continue
		}
		for _, late := range []func(int) time.Duration{zero, maxLate, random, random} {
			k, issue := simulate(nb, na, p, d, late)
			if k == -1 || issue.Before(a.InServiceAtD) {
				t.Fatalf("case %d (%s, V=%s, D=%s): issuance %d at %s in service before DueBy %s", i, p.Source, Days(v), d, k, issue, a.InServiceAtD)
			}
			if l := LastSafeIssue(d, v, r); !issue.After(l.Add(-p.Check)) || issue.After(d) {
				t.Fatalf("case %d: issuance %s not in (L-Check=%s, D=%s]", i, issue, l.Add(-p.Check), d)
			}
		}
		if k, _ := simulate(nb, na, p, d, maxLate); time.Duration(k) != a.InServiceAtD.Sub(a.FirstRenewal)/period {
			t.Fatalf("case %d (%s): latest renewals put issuance %d in service; Assess dated %s", i, p.Source, k, a.InServiceAtD)
		}
	}
	t.Logf("%d cases, %d forced replacements", cases, forced)
}

func TestTraefikDurations(t *testing.T) {
	if p, ok := TraefikFor(2160 * time.Hour); !ok || p.Before != 30*Day {
		t.Fatalf("90 days: %+v", p)
	}
	if p, ok := TraefikFor(45 * Day); !ok || p.Before != 10*Day {
		t.Fatalf("45 days: %+v", p)
	}
	if _, ok := TraefikFor(7 * Day); ok {
		t.Fatal("7 days should not be modelled")
	}
	if Days(30*Day) != "30 d" || Days(36*time.Hour) != "36h0m0s" {
		t.Fatal("Days formatting")
	}
}
