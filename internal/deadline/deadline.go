// Package deadline answers, for one certificate: will the certificate in
// service when a CA stops being trusted come from that CA, and by when must
// the renewal configuration change so that it does not?
package deadline

import (
	"fmt"
	"time"
)

const Day = 24 * time.Hour

// Kind is how a client decides when to renew.
type Kind int

const (
	FixedBefore  Kind = iota // renew a fixed time before expiry (certbot < 4.0, lego --days, Traefik, ACM)
	FractionLeft             // renew when a fraction of the lifetime remains (certbot >= 4.0, Caddy, cert-manager)
	AfterIssue               // renew a fixed time after issuance (acme.sh: 60 days)
	Manual                   // nothing renews automatically (imported certificates)
)

// Policy is a client's renewal rule, with how often it checks.
type Policy struct {
	Kind       Kind
	Before     time.Duration // FixedBefore
	Fraction   float64       // FractionLeft: renew when Fraction of the lifetime remains
	Short      float64       // FractionLeft: fraction used when the lifetime is under ShortBelow
	ShortBelow time.Duration
	After      time.Duration // AfterIssue
	Check      time.Duration // the client looks this often; renewal lands within one interval
	Source     string        // where the rule came from, for the evidence record
}

// RenewBefore is r: how long before expiry a certificate of the given
// validity is replaced. Manual policies return 0 (served until expiry).
func (p Policy) RenewBefore(validity time.Duration) time.Duration {
	switch p.Kind {
	case FixedBefore:
		return min(p.Before, validity)
	case FractionLeft:
		f := p.Fraction
		if p.ShortBelow > 0 && validity < p.ShortBelow {
			f = p.Short
		}
		return time.Duration(f * float64(validity))
	case AfterIssue:
		return max(validity-p.After, 0)
	}
	return 0
}

// LastSafeIssue is L = D - (V - r): a certificate issued after L by an
// affected CA is still in service at D under ordinary renewal.
func LastSafeIssue(caDeadline time.Time, validity, renewBefore time.Duration) time.Time {
	return caDeadline.Add(-(validity - renewBefore))
}

// StillServedAt reports whether an issued certificate is still in service
// at the CA deadline: its renewal point notAfter - r is not before D.
func StillServedAt(notAfter, caDeadline time.Time, renewBefore time.Duration) bool {
	return !notAfter.Add(-renewBefore).Before(caDeadline)
}

// Action is what the deadline queue asks the customer to do.
type Action string

const (
	FixBeforeRenewal Action = "fix-config-before-renewal" // natural renewal will pick up the fix in time
	ForceReplace     Action = "force-replacement"         // fix, then force a renewal before the deadline
)

// Assessment is the deadline answer for one certificate.
type Assessment struct {
	Action        Action    `json:"action"`
	DueBy         time.Time `json:"due_by"`          // when the action must be done
	FirstRenewal  time.Time `json:"first_renewal"`   // earliest natural renewal of the current certificate
	InServiceAtD  time.Time `json:"in_service_at_d"` // issuance instant of the certificate in service at D (zero if the current one)
	LastSafeIssue time.Time `json:"last_safe_issue"`
	RenewBefore   string    `json:"renew_before"`
	Note          string    `json:"note,omitempty"`
}

// Assess plans one affected certificate. notBefore and notAfter describe the
// certificate in service now; future certificates are assumed to have the
// same validity. margin is time kept in hand before D for a forced
// replacement and its verification.
func Assess(notBefore, notAfter time.Time, p Policy, caDeadline, now time.Time, margin time.Duration) Assessment {
	v := notAfter.Sub(notBefore)
	r := p.RenewBefore(v)
	a := Assessment{LastSafeIssue: LastSafeIssue(caDeadline, v, r), RenewBefore: r.String()}
	force := func(note string) Assessment {
		a.Action, a.DueBy, a.Note = ForceReplace, caDeadline.Add(-margin), note
		return a
	}
	if p.Kind == Manual {
		return force("nothing renews this certificate automatically")
	}
	first := notAfter.Add(-r)
	a.FirstRenewal = first
	// The renewal lands within one check interval of its point. If that
	// window reaches D, the current certificate may still be in service.
	if !first.Add(p.Check).Before(caDeadline) {
		return force("the current certificate is still in service on the deadline")
	}
	period := v - r // time each future certificate stays in service
	if period <= 0 {
		return force("renewal period is not positive; check the policy")
	}
	// Renewal k is due at first + k*period, but each renewal lands up to one
	// check interval late, and the lateness carries into the next cycle:
	// issuance k falls in [first + k*period, first + k*period + (k+1)*Check).
	// Issuance k can be the one in service at D when issuance k+1 can still
	// be after D, that is first + (k+1)*period + (k+2)*Check > D. The
	// smallest such k gives the earliest issuance that can be in service on
	// the deadline, and the fix must be in place before it.
	k := (caDeadline.Sub(first) - p.Check) / (period + p.Check)
	issue := first.Add(time.Duration(k) * period)
	a.InServiceAtD = issue
	if !issue.After(now) {
		return force("the issuance that will be in service on the deadline has already happened")
	}
	a.Action, a.DueBy = FixBeforeRenewal, issue
	return a
}

// String renders a duration in whole days when it is one, for reports.
func Days(d time.Duration) string {
	if d%Day == 0 {
		return fmt.Sprintf("%d d", d/Day)
	}
	return d.String()
}
