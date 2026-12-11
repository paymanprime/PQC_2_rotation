// Package canary decides whether a staged change is safe to widen. It
// compares handshake failures on the hosts that have the change (canary)
// with those that do not (control), window by window, with Wald's
// sequential probability ratio test, and recommends promotion, rollback,
// or that the traffic is too thin to decide.
//
// The test is on failures, conditional on how much traffic each arm
// carried. If failures arrive as Poisson processes with rates λc·nc and
// λb·nb in a window where the arms carried nc and nb handshakes, then given
// F failures in total the canary's share is Binomial(F, π), with
// π0 = nc/(nc+nb) when the change is harmless (λc = λb) and
// π1 = k·nc/(k·nc+nb) when it multiplies the failure rate by k. The ratio
// depends only on the two arms' exposure, not on the baseline failure rate,
// so a failure spike that hits both arms (an upstream outage, a bad client
// release) does not look like a bad change.
package canary

import (
	"fmt"
	"math"
	"sort"
)

type Counts struct {
	Handshakes int `json:"handshakes"`
	Failures   int `json:"failures"`
}

// Window is one interval's counts for one client class.
type Window struct {
	Class   string `json:"class"`
	Canary  Counts `json:"canary"`
	Control Counts `json:"control"`
}

type Action string

const (
	Continue     Action = "continue"
	Promote      Action = "promote"
	Rollback     Action = "rollback"
	Insufficient Action = "insufficient" // fall back to the lab result and a soak
)

type Config struct {
	Alpha, Beta float64 // false rollback and missed bad change, per test
	RelRisk     float64 // k: the failure-rate multiplier the change must not exceed
	// A class whose canary handshakes reach ZeroSuccessMin with no success,
	// while control succeeds, is rolled back at once.
	ZeroSuccessMin int
	// A class that succeeds on control but is absent from the canary's
	// successes, when at least MissingClassMin of its successes were
	// expected there, is rolled back. This catches a lockout when failed
	// handshakes carry no class (an nginx error line has no user agent):
	// under a harmless change the chance of zero when 20 are expected is
	// about 2e-9.
	MissingClassMin float64
	// MaxFailures bounds the pooled test: past it without a decision the
	// answer is Insufficient (Wald's test ends with probability 1, but
	// a canary window does not last for ever).
	MaxFailures int
	// MaxWindows bounds the canary's duration in windows (288 five-minute
	// windows is a day). The test learns only from failures, so a healthy
	// quiet endpoint never decides on its own.
	MaxWindows int
	// Classes with fewer than this many control failures are not tested on
	// their own; they still count in the pooled test.
	ClassMinFailures int
}

func Default() Config {
	return Config{Alpha: 0.05, Beta: 0.10, RelRisk: 2, ZeroSuccessMin: 20, MaxFailures: 2000, MaxWindows: 288, ClassMinFailures: 30, MissingClassMin: 20}
}

type test struct {
	llr      float64
	failures int
}

// Controller holds one pooled test and one test per client class.
type Controller struct {
	cfg         Config
	upper       float64 // ln((1-β)/α): roll back
	lower       float64 // ln(β/(1-α)): promote
	classUpper  float64 // Bonferroni-adjusted rollback bound for class tests
	pooled      test
	windows     int
	classes     map[string]*test
	classTotals map[string]*[2]Counts
	decided     *Decision
}

type Decision struct {
	Action  Action             `json:"action"`
	Reason  string             `json:"reason"`
	LLR     float64            `json:"llr"`
	Upper   float64            `json:"upper"`
	Lower   float64            `json:"lower"`
	Classes map[string]float64 `json:"class_llr,omitempty"`
	Totals  map[string][2]Counts
}

func New(cfg Config, classes int) *Controller {
	if classes < 1 {
		classes = 1
	}
	c := &Controller{cfg: cfg, classes: map[string]*test{}, classTotals: map[string]*[2]Counts{}}
	c.upper = math.Log((1 - cfg.Beta) / cfg.Alpha)
	c.lower = math.Log(cfg.Beta / (1 - cfg.Alpha))
	c.classUpper = math.Log((1 - cfg.Beta) / (cfg.Alpha / float64(classes)))
	return c
}

// increment is the log-likelihood ratio contributed by one window.
func increment(k float64, w Window) float64 {
	nc, nb := float64(w.Canary.Handshakes), float64(w.Control.Handshakes)
	if nc <= 0 || nb <= 0 {
		return 0
	}
	p0 := nc / (nc + nb)
	p1 := k * nc / (k*nc + nb)
	return float64(w.Canary.Failures)*math.Log(p1/p0) + float64(w.Control.Failures)*math.Log((1-p1)/(1-p0))
}

// Observe adds windows (one per class for the same interval) and returns
// the decision so far. Once a decision other than Continue is made it is
// final.
func (c *Controller) Observe(ws ...Window) Decision {
	if c.decided != nil {
		return *c.decided
	}
	c.windows++
	// The pooled test uses the interval's totals, so failures that carry no
	// class (an nginx error line has no user agent) still count against the
	// arm they happened on. The class tests are per class.
	var all Window
	for _, w := range ws {
		all.Canary.Handshakes += w.Canary.Handshakes
		all.Canary.Failures += w.Canary.Failures
		all.Control.Handshakes += w.Control.Handshakes
		all.Control.Failures += w.Control.Failures
	}
	c.pooled.llr += increment(c.cfg.RelRisk, all)
	c.pooled.failures += all.Canary.Failures + all.Control.Failures
	for _, w := range ws {
		inc := increment(c.cfg.RelRisk, w)
		t := c.classes[w.Class]
		if t == nil {
			t = &test{}
			c.classes[w.Class] = t
			c.classTotals[w.Class] = &[2]Counts{}
		}
		t.llr += inc
		t.failures += w.Canary.Failures + w.Control.Failures
		tot := c.classTotals[w.Class]
		tot[0].Handshakes += w.Canary.Handshakes
		tot[0].Failures += w.Canary.Failures
		tot[1].Handshakes += w.Control.Handshakes
		tot[1].Failures += w.Control.Failures
	}
	d := Decision{Action: Continue, LLR: c.pooled.llr, Upper: c.upper, Lower: c.lower, Classes: map[string]float64{}, Totals: map[string][2]Counts{}}
	names := make([]string, 0, len(c.classes))
	for n := range c.classes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tot := c.classTotals[n]
		d.Classes[n] = c.classes[n].llr
		d.Totals[n] = *tot
		// A class locked out entirely: no amount of statistics needed.
		if tot[0].Handshakes >= c.cfg.ZeroSuccessMin && tot[0].Failures == tot[0].Handshakes && tot[1].Handshakes > tot[1].Failures {
			d.Action, d.Reason = Rollback, fmt.Sprintf("class %s: %d canary handshakes, none succeeded", n, tot[0].Handshakes)
			c.decided = &d
			return d
		}
		if tot[1].Failures >= c.cfg.ClassMinFailures && c.classes[n].llr >= c.classUpper {
			d.Action, d.Reason = Rollback, fmt.Sprintf("class %s: failure ratio test crossed %.2f", n, c.classUpper)
			c.decided = &d
			return d
		}
	}
	if n, exp := c.missingClass(); n != "" {
		d.Action, d.Reason = Rollback, fmt.Sprintf("class %s: no successful canary handshakes where %.0f were expected from control's mix", n, exp)
		c.decided = &d
		return d
	}
	switch {
	case c.pooled.llr >= c.upper:
		d.Action, d.Reason = Rollback, fmt.Sprintf("canary failures exceed %.1f times control (log-likelihood ratio %.2f >= %.2f)", c.cfg.RelRisk, c.pooled.llr, c.upper)
	case c.pooled.llr <= c.lower:
		d.Action, d.Reason = Promote, fmt.Sprintf("canary failures consistent with control (log-likelihood ratio %.2f <= %.2f)", c.pooled.llr, c.lower)
	case c.pooled.failures >= c.cfg.MaxFailures:
		d.Action, d.Reason = Insufficient, fmt.Sprintf("no decision after %d failures", c.pooled.failures)
	case c.cfg.MaxWindows > 0 && c.windows >= c.cfg.MaxWindows:
		d.Action, d.Reason = Insufficient, fmt.Sprintf("no decision after %d windows (%d failures)", c.windows, c.pooled.failures)
	default:
		return d
	}
	c.decided = &d
	return d
}

// SPRT is the one-sample test of the build plan, against a known baseline
// failure rate p0. It is used for a soak, when there is no control arm.
type SPRT struct {
	stepFail, stepOK, upper, lower, llr float64
	N, Failures                         int
}

func NewSPRT(p0, p1, alpha, beta float64) *SPRT {
	return &SPRT{stepFail: math.Log(p1 / p0), stepOK: math.Log((1 - p1) / (1 - p0)),
		upper: math.Log((1 - beta) / alpha), lower: math.Log(beta / (1 - alpha))}
}

// Observe returns +1 to roll back, -1 to promote, 0 to keep watching.
func (s *SPRT) Observe(failed bool) int {
	s.N++
	if failed {
		s.Failures++
		s.llr += s.stepFail
	} else {
		s.llr += s.stepOK
	}
	switch {
	case s.llr >= s.upper:
		return +1
	case s.llr <= s.lower:
		return -1
	}
	return 0
}

// ObserveCounts adds n handshakes of which f failed, at once (a soak
// window), and returns as Observe does.
func (s *SPRT) ObserveCounts(n, f int) int {
	if f > n {
		f = n
	}
	s.N += n
	s.Failures += f
	s.llr += float64(f)*s.stepFail + float64(n-f)*s.stepOK
	switch {
	case s.llr >= s.upper:
		return +1
	case s.llr <= s.lower:
		return -1
	}
	return 0
}

// LLR is the log-likelihood ratio so far.
func (s *SPRT) LLR() float64 { return s.llr }

// ExpectedN is Wald's approximation to the average number of handshakes
// before the one-sample test decides, when the true failure rate is p.
func ExpectedN(p0, p1, alpha, beta, p float64) float64 {
	a, b := math.Log((1-beta)/alpha), math.Log(beta/(1-alpha))
	z := p*math.Log(p1/p0) + (1-p)*math.Log((1-p1)/(1-p0))
	var pa float64 // probability of accepting H0 (promote) at p
	switch p {
	case p0:
		pa = 1 - alpha
	case p1:
		pa = beta
	default:
		return math.NaN()
	}
	return (pa*b + (1-pa)*a) / z
}

func (c *Controller) missingClass() (string, float64) {
	if c.cfg.MissingClassMin <= 0 {
		return "", 0
	}
	var canaryOK, controlOK float64
	for _, tot := range c.classTotals {
		canaryOK += float64(tot[0].Handshakes - tot[0].Failures)
		controlOK += float64(tot[1].Handshakes - tot[1].Failures)
	}
	if controlOK == 0 {
		return "", 0
	}
	names := make([]string, 0, len(c.classTotals))
	for n := range c.classTotals {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tot := c.classTotals[n]
		if n == "unclassified" || tot[0].Handshakes-tot[0].Failures > 0 {
			continue
		}
		exp := canaryOK * float64(tot[1].Handshakes-tot[1].Failures) / controlOK
		if exp >= c.cfg.MissingClassMin {
			return n, exp
		}
	}
	return "", 0
}
