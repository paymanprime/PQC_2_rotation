// Package queue turns findings into the deadline queue: what is affected,
// what must change, by when, and to which key type.
package queue

import (
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/deadline"
)

type Item struct {
	Finding    collect.Finding      `json:"finding"`
	Status     string               `json:"status"` // affected, renewal-will-fail, compliant, unknown
	Reason     string               `json:"reason"`
	Catalogue  catalogue.Entry      `json:"catalogue"`
	Assessment *deadline.Assessment `json:"assessment,omitempty"`
	DatesFrom  string               `json:"dates_from,omitempty"`
	Due        time.Time            `json:"due,omitzero"`
	Target     string               `json:"target,omitempty"` // key type the template should set
}

// maxRSA is the RSA size each client can request closest to RSA 3072.
var maxRSA = map[string]string{"caddy": "rsa4096", "traefik": "rsa4096"}

// Target picks the key type a change should set for this CA: ECDSA P-384
// when the CA's ECDSA chain is compliant (or unknown, to be measured),
// otherwise RSA, at 3072 bits where the client supports it.
func Target(cat *catalogue.Catalogue, f collect.Finding) string {
	if f.CA == "amazon" {
		if cat.Lookup("amazon", "ec384").Status == catalogue.Compliant {
			return "ec384"
		}
		return "rsa2048"
	}
	ec := cat.Lookup(f.CA, "ec384")
	if ec.Status != catalogue.Affected {
		return "ec384"
	}
	if r, ok := maxRSA[f.Client]; ok {
		return r
	}
	return "rsa3072"
}

// Options are the queue's assumptions.
type Options struct {
	Now      time.Time
	Margin   time.Duration            // kept in hand before a deadline for forced replacements
	Validity map[string]time.Duration // assumed validity when no certificate dates are known, by CA host
}

func (o Options) validity(ca string) time.Duration {
	if v, ok := o.Validity[catalogue.Host(ca)]; ok {
		return v
	}
	if ca == "amazon" {
		return 198 * deadline.Day
	}
	return 90 * deadline.Day
}

// Build ranks findings. Certificate files supply real dates to the ACME
// finding for the same name; without them the queue assumes the
// certificate was issued today, which is the latest it can be in service.
func Build(cat *catalogue.Catalogue, fs []collect.Finding, o Options) []Item {
	issued := map[string]collect.Finding{}
	for _, f := range fs {
		if f.Client == "certfile" {
			issued[f.Subject] = f
		}
	}
	var items []Item
	for _, f := range fs {
		if f.Client == "certfile" {
			continue // used for dates; its own CA is judged by the chain package
		}
		e := cat.Lookup(f.CA, f.KeyType)
		it := Item{Finding: f, Catalogue: e, Target: Target(cat, f)}
		nb, na := f.NotBefore, f.NotAfter
		it.DatesFrom = "certificate"
		if na.IsZero() {
			for _, name := range strings.Split(f.Subject, ",") {
				if c, ok := issued[name]; ok {
					nb, na, it.DatesFrom = c.NotBefore, c.NotAfter, "certificate file "+c.File
					break
				}
			}
		}
		if na.IsZero() {
			nb, na = o.Now, o.Now.Add(o.validity(f.CA))
			it.DatesFrom = "assumed issued today"
		}
		switch {
		case e.IssuancePaused:
			it.Status, it.Reason = "renewal-will-fail", "the CA has paused issuance for this key type: the next renewal fails"
			r := f.Renewal.RenewBefore(na.Sub(nb))
			it.Due = na.Add(-r)
			if it.Due.Before(o.Now) {
				it.Due = o.Now
			}
			a := deadline.Assess(nb, na, f.Renewal, e.Deadline, o.Now, o.Margin)
			it.Assessment = &a
			if a.DueBy.Before(it.Due) {
				it.Due = a.DueBy
			}
		case e.Status == catalogue.Affected:
			a := deadline.Assess(nb, na, f.Renewal, e.Deadline, o.Now, o.Margin)
			if f.CA == "amazon" && a.Action == deadline.FixBeforeRenewal {
				// ACM renews with the same key algorithm, so its renewal
				// cannot carry a fix: every affected ACM certificate is
				// replaced by a new one, which can happen any time before D.
				a.Action, a.DueBy = deadline.ForceReplace, e.Deadline.Add(-o.Margin)
				a.Note = "ACM renewal keeps the key algorithm; replace the certificate"
			}
			it.Status, it.Reason, it.Assessment, it.Due = "affected", "this CA issues this key type through a P-256 CA key", &a, a.DueBy
		case e.Status == catalogue.Compliant:
			it.Status, it.Reason = "compliant", "this CA's chain for this key type avoids P-256 CA keys"
		default:
			it.Status, it.Reason = "unknown", "no measurement for this CA and key type: probe the served chain or measure in the lab"
		}
		items = append(items, it)
	}
	rank := map[string]int{"renewal-will-fail": 0, "affected": 1, "unknown": 2, "compliant": 3}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		return a.Due.Before(b.Due)
	})
	return items
}
