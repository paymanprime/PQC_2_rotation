package canary

import (
	"math"
	"math/rand/v2"
	"strings"
	"testing"
)

// The build plan quotes about 1,290 handshakes for a healthy change at a
// 0.5% baseline with p1 = 1%, alpha 5%, beta 10%.
func TestExpectedN(t *testing.T) {
	n := ExpectedN(0.005, 0.01, 0.05, 0.10, 0.005)
	if math.Abs(n-1289) > 2 {
		t.Fatalf("ASN under H0: %.0f", n)
	}
	t.Logf("one-sample test: expected handshakes to promote %.0f, to roll back a 1%% change %.0f", n, ExpectedN(0.005, 0.01, 0.05, 0.10, 0.01))
}

// sim runs one canary: windows of `per` handshakes, a fraction `share` to
// the canary; the base failure rate follows rate(i) for window i and the
// canary's is k times that.
func sim(r *rand.Rand, cfg Config, k, share float64, per int, rate func(int) float64) (Action, int) {
	c := New(cfg, 1)
	for i := 0; i < 100000; i++ {
		p := rate(i)
		nc := binom(r, per, share)
		nb := per - nc
		w := Window{Class: "all", Canary: Counts{nc, binom(r, nc, math.Min(1, k*p))}, Control: Counts{nb, binom(r, nb, p)}}
		if d := c.Observe(w); d.Action != Continue {
			return d.Action, i + 1
		}
	}
	return Insufficient, 100000
}

func binom(r *rand.Rand, n int, p float64) int {
	if float64(n)*p*(1-p) > 25 { // normal approximation when the variance is large
		v := float64(n)*p + r.NormFloat64()*math.Sqrt(float64(n)*p*(1-p))
		return max(0, min(n, int(math.Round(v))))
	}
	k := 0
	for i := 0; i < n; i++ {
		if r.Float64() < p {
			k++
		}
	}
	return k
}

// TestOperatingCharacteristics measures false rollbacks under a harmless
// change and detections under a change that doubles failures, by
// simulation, against the nominal alpha 5% and beta 10%.
func TestOperatingCharacteristics(t *testing.T) {
	r := rand.New(rand.NewPCG(2027, 3))
	cfg := Default()
	const trials = 2000
	flat := func(int) float64 { return 0.005 }
	var falseRB, detect, windows0, windows1 int
	for i := 0; i < trials; i++ {
		a, n := sim(r, cfg, 1, 0.1, 5000, flat)
		if a == Rollback {
			falseRB++
		}
		windows0 += n
		b, m := sim(r, cfg, 2, 0.1, 5000, flat)
		if b == Rollback {
			detect++
		}
		windows1 += m
	}
	fr, pw := float64(falseRB)/trials, float64(detect)/trials
	t.Logf("harmless change: false rollback %.3f (nominal <= %.2f), mean %.1f windows of 5,000", fr, cfg.Alpha, float64(windows0)/trials)
	t.Logf("change doubling failures: rolled back %.3f (nominal >= %.2f), mean %.1f windows", pw, 1-cfg.Beta, float64(windows1)/trials)
	// Three standard errors of slack on the simulation.
	if fr > cfg.Alpha+3*math.Sqrt(cfg.Alpha*(1-cfg.Alpha)/trials) || pw < 1-cfg.Beta-3*math.Sqrt(cfg.Beta*(1-cfg.Beta)/trials) {
		t.Fatalf("operating characteristics off: %.3f %.3f", fr, pw)
	}
}

// TestDriftDoesNotLookLikeABadChange: the base failure rate quadruples for
// a while in both arms. The one-sample test against a fixed baseline rolls
// back a harmless change most of the time; the two-arm test does not.
func TestDriftDoesNotLookLikeABadChange(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 11))
	cfg := Default()
	spike := func(i int) float64 {
		if i >= 1 && i < 30 {
			return 0.02
		}
		return 0.005
	}
	const trials = 1000
	var twoArm, oneSample int
	for i := 0; i < trials; i++ {
		if a, _ := sim(r, cfg, 1, 0.1, 5000, spike); a == Rollback {
			twoArm++
		}
		s := NewSPRT(0.005, 0.01, cfg.Alpha, cfg.Beta)
		for w := 0; w < 60; w++ {
			p := spike(w)
			nc := binom(r, 5000, 0.1)
			f := binom(r, nc, p)
			d := 0
			for j := 0; j < nc && d == 0; j++ {
				d = s.Observe(j < f)
			}
			if d == +1 {
				oneSample++
				break
			}
			if d == -1 {
				break
			}
		}
	}
	t.Logf("harmless change during a 4x failure spike: two-arm test rolls back %.3f, one-sample test %.3f", float64(twoArm)/trials, float64(oneSample)/trials)
	if float64(twoArm)/trials > cfg.Alpha+3*math.Sqrt(cfg.Alpha*(1-cfg.Alpha)/trials) || oneSample < trials/2 {
		t.Fatalf("two-arm %d, one-sample %d of %d", twoArm, oneSample, trials)
	}
}

// TestLockedOutClass: one client class cannot connect to the canary at
// all, while the large class does slightly better there than on control.
// Pooled, the evidence says promote; per class, it is a lockout.
func TestLockedOutClass(t *testing.T) {
	java := Window{Class: "java8", Canary: Counts{20, 20}, Control: Counts{180, 0}}
	browsers := Window{Class: "browsers", Canary: Counts{10000, 0}, Control: Counts{90000, 450}}
	pooled := increment(2, java) + increment(2, browsers)
	d := New(Default(), 2).Observe(java, browsers)
	if pooled > Default().Alpha || d.Action != Rollback {
		t.Fatalf("pooled llr %.1f, decision %+v", pooled, d)
	}
	t.Logf("pooled log-likelihood ratio %.1f (would promote); decision: %s", pooled, d.Reason)
}

func TestThinTraffic(t *testing.T) {
	cfg := Default()
	c := New(cfg, 1)
	d := Decision{Action: Continue}
	for i := 0; i < 1000 && d.Action == Continue; i++ {
		d = c.Observe(Window{Class: "all", Canary: Counts{5, 0}, Control: Counts{45, 0}})
	}
	if d.Action != Insufficient {
		t.Fatal(d)
	}
	t.Logf("%s", d.Reason)
}

// TestMissingClass: failures arrive unclassified (from an error log), so
// only the composition of successes shows that Java clients are locked out.
func TestMissingClass(t *testing.T) {
	c := New(Default(), 3)
	d := c.Observe(
		Window{Class: "browsers", Canary: Counts{1900, 0}, Control: Counts{17100, 0}},
		Window{Class: "java", Canary: Counts{0, 0}, Control: Counts{900, 0}},
		Window{Class: "unclassified", Canary: Counts{100, 100}, Control: Counts{10, 10}},
	)
	if d.Action != Rollback || !strings.Contains(d.Reason, "java") {
		t.Fatalf("%+v", d)
	}
	t.Logf("%s", d.Reason)
}

// TestObserveCounts: counts at once give the same ratio as one handshake
// at a time.
func TestObserveCounts(t *testing.T) {
	a, b := NewSPRT(0.005, 0.01, 0.05, 0.1), NewSPRT(0.005, 0.01, 0.05, 0.1)
	for i := 0; i < 500; i++ {
		a.Observe(i%100 == 0)
	}
	b.ObserveCounts(500, 5)
	if math.Abs(a.LLR()-b.LLR()) > 1e-9 || a.N != b.N || a.Failures != b.Failures {
		t.Fatalf("%v %v", a.LLR(), b.LLR())
	}
}
