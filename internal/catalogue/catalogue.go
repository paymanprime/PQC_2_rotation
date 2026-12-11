// Package catalogue records, for each CA and key family, whether the chain
// that CA issues today avoids P-256 CA keys, and how we know. Seed entries
// come from documentation or reports; the lab's weekly issuance job
// replaces them with measured entries.
package catalogue

import (
	"net/url"
	"strings"
	"time"
)

type Status string

const (
	Compliant Status = "compliant"
	Affected  Status = "affected"
	Unknown   Status = "unknown"
)

// Chrome is the date Chrome stops trusting chains with P-256 CA keys.
var Chrome = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

type Entry struct {
	CA             string    `json:"ca"`     // directory host, or "amazon"
	Family         string    `json:"family"` // "ecdsa", "rsa", or an ACM key such as "ec384"
	Status         Status    `json:"status"`
	Deadline       time.Time `json:"deadline,omitzero"` // when the affected chain stops working, if earlier than Chrome
	IssuancePaused bool      `json:"issuance_paused,omitempty"`
	Chain          string    `json:"chain"`
	Source         string    `json:"source"` // documented, reported or measured, with the reference
}

type Catalogue struct{ entries map[string]Entry }

func key(ca, family string) string { return ca + "|" + family }

// Host reduces a directory URL to its host; "amazon" and other labels pass through.
func Host(ca string) string {
	if u, err := url.Parse(ca); err == nil && u.Host != "" {
		return u.Host
	}
	return ca
}

// Family maps a normalised key type to the family a CA's issuance depends on.
func Family(ca, keyType string) string {
	if ca == "amazon" {
		return keyType // ACM picks the intermediate by exact key algorithm
	}
	switch {
	case strings.HasPrefix(keyType, "ec"):
		return "ecdsa"
	case strings.HasPrefix(keyType, "rsa"):
		return "rsa"
	}
	return keyType
}

func New(entries ...Entry) *Catalogue {
	c := &Catalogue{entries: map[string]Entry{}}
	for _, e := range entries {
		c.entries[key(e.CA, e.Family)] = e
	}
	return c
}

// Merge replaces entries, for example with lab measurements.
func (c *Catalogue) Merge(es ...Entry) {
	for _, e := range es {
		c.entries[key(e.CA, e.Family)] = e
	}
}

// Lookup returns what is known for a CA and key type. Unknown CAs are
// reported as unknown, never assumed compliant.
func (c *Catalogue) Lookup(ca, keyType string) Entry {
	h, fam := Host(ca), Family(Host(ca), keyType)
	if e, ok := c.entries[key(h, fam)]; ok {
		if e.Status == Affected && e.Deadline.IsZero() {
			e.Deadline = Chrome
		}
		return e
	}
	return Entry{CA: h, Family: fam, Status: Unknown, Source: "no entry: measure by lab issuance or probe the served chain"}
}

// Seed is the catalogue as of 10 December 2026.
func Seed() *Catalogue {
	le, gts := "acme-v02.api.letsencrypt.org", "dv.acme-v02.api.pki.goog"
	return New(
		Entry{CA: le, Family: "ecdsa", Status: Compliant, Chain: "P-384 intermediates (E7-E9) to ISRG Root X2 (P-384), cross-signed by ISRG Root X1 (RSA 4096)",
			Source: "documented: letsencrypt.org/certificates"},
		Entry{CA: le, Family: "rsa", Status: Compliant, Chain: "RSA 2048 intermediates to ISRG Root X1 (RSA 4096)",
			Source: "documented: letsencrypt.org/certificates"},
		Entry{CA: gts, Family: "ecdsa", Status: Affected, IssuancePaused: true,
			Deadline: time.Date(2027, 3, 3, 0, 0, 0, 0, time.UTC),
			Chain:    "P-256 intermediate; ECDSA issuance paused; intermediates to be revoked about 3 March (estimate)",
			Source:   "reported: Oh Dear, 8 December 2026"},
		Entry{CA: gts, Family: "rsa", Status: Unknown, Source: "not yet measured"},
		Entry{CA: "acme.zerossl.com", Family: "ecdsa", Status: Unknown, Source: "not yet measured"},
		Entry{CA: "acme.zerossl.com", Family: "rsa", Status: Unknown, Source: "not yet measured"},
		Entry{CA: "amazon", Family: "ec256", Status: Affected, Chain: "Amazon ECDSA 256 intermediates to Amazon Root CA 3 (P-256)",
			Source: "reported: Classmethod, 6 December 2026"},
		Entry{CA: "amazon", Family: "ec384", Status: Compliant, Chain: "Amazon ECDSA 384 intermediates to Amazon Root CA 4 (P-384)",
			Source: "reported: Classmethod, 6 December 2026"},
		Entry{CA: "amazon", Family: "rsa2048", Status: Compliant, Chain: "Amazon RSA 2048 intermediates to Amazon Root CA 1",
			Source: "reported: Oh Dear, 8 December 2026"},
	)
}
