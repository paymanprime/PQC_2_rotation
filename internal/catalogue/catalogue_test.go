package catalogue

import (
	"testing"
	"time"
)

func TestLookup(t *testing.T) {
	c := Seed()
	if e := c.Lookup("https://dv.acme-v02.api.pki.goog/directory", "ec384"); e.Status != Affected || !e.IssuancePaused || e.Deadline.Day() != 3 {
		t.Fatalf("GTS ECDSA: %+v", e)
	}
	if e := c.Lookup("amazon", "ec256"); e.Status != Affected || !e.Deadline.Equal(Chrome) {
		t.Fatalf("ACM P-256 defaults to the Chrome date: %+v", e)
	}
	if e := c.Lookup("amazon", "ec384"); e.Status != Compliant {
		t.Fatalf("ACM P-384: %+v", e)
	}
	if e := c.Lookup("https://acme.example-ca.test/dir", "rsa2048"); e.Status != Unknown || e.CA != "acme.example-ca.test" {
		t.Fatalf("unknown CA must be unknown, not compliant: %+v", e)
	}
	// A lab measurement replaces a seed entry.
	c.Merge(Entry{CA: "acme.zerossl.com", Family: "ecdsa", Status: Compliant, Source: "measured: lab issuance " + time.Now().Format("2006-01-02")})
	if e := c.Lookup("https://acme.zerossl.com/v2/DV90", "ec256"); e.Status != Compliant {
		t.Fatalf("merge: %+v", e)
	}
}
