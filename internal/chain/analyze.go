// Package chain decides whether a served certificate chain survives Chrome's
// distrust of CA keys on P-256.
package chain

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"
)

// Verdict orders from best to worst so that the worst across addresses can
// be taken with max.
type Verdict int

const (
	Pass        Verdict = iota // every path built from served certificates avoids P-256 CA keys
	PassWarn                   // a compliant served path exists, but so does a non-compliant one
	AtRisk                     // a compliant path exists only through a certificate not served
	Incomplete                 // no path to a Chrome root from what is served and known
	Fail                       // no path valid on the deadline avoids P-256 CA keys
	NotValidNow                // the chain does not validate today for another reason
)

func (v Verdict) String() string {
	return [...]string{"pass", "pass-with-warning", "at-risk", "incomplete", "fail", "not-valid-now"}[v]
}

// CA describes one CA certificate on a path.
type CA struct {
	Subject     string    `json:"subject"`
	Key         string    `json:"key"`
	P256        bool      `json:"p256"`
	NotAfter    time.Time `json:"not_after"`
	Anchor      bool      `json:"anchor"`
	Constrained bool      `json:"constrained,omitempty"`
}

// Analysis is the outcome for one served chain.
type Analysis struct {
	Verdict       Verdict   `json:"-"`
	VerdictName   string    `json:"verdict"`
	Reason        string    `json:"reason"`
	LeafSubject   string    `json:"leaf_subject"`
	LeafKey       string    `json:"leaf_key"`
	LeafNotAfter  time.Time `json:"leaf_not_after"`
	Replaced      bool      `json:"replaced_before_deadline"`
	EvaluatedAt   time.Time `json:"evaluated_at"`
	ServedPaths   [][]CA    `json:"served_paths"`
	CompliantPath []CA      `json:"compliant_path,omitempty"`
	Fingerprint   [32]byte  `json:"-"`
}

// Fingerprint identifies a served chain: SHA-256 over the DER certificates
// in the order served, each prefixed by its length.
func Fingerprint(served []*x509.Certificate) [32]byte {
	h := sha256.New()
	for _, c := range served {
		n := len(c.Raw)
		h.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
		h.Write(c.Raw)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// compliant reports whether no CA certificate on the path has a P-256 key.
// path[0] is the leaf, which the rule does not cover.
func compliant(path []*x509.Certificate) bool {
	for _, c := range path[1:] {
		if IsP256(c) {
			return false
		}
	}
	return true
}

func (s *Store) describe(path []*x509.Certificate) []CA {
	out := make([]CA, 0, len(path)-1)
	for i, c := range path[1:] {
		a, isAnchor := s.Anchors[sha256.Sum256(c.Raw)]
		out = append(out, CA{
			Subject: c.Subject.String(), Key: KeyType(c), P256: IsP256(c), NotAfter: c.NotAfter,
			Anchor: isAnchor && i == len(path)-2, Constrained: isAnchor && a.Constrained,
		})
	}
	return out
}

// Analyze classifies a served chain (leaf first, as sent by the server)
// for host, at time now, against a distrust that starts at deadline.
func (s *Store) Analyze(host string, served []*x509.Certificate, now, deadline time.Time) Analysis {
	leaf := served[0]
	a := Analysis{LeafSubject: leaf.Subject.String(), LeafKey: KeyType(leaf),
		LeafNotAfter: leaf.NotAfter, Fingerprint: Fingerprint(served)}

	servedPool := x509.NewCertPool()
	for _, c := range served[1:] {
		servedPool.AddCert(c)
	}
	knownPool := s.Intermediates.Clone()
	for _, c := range served[1:] {
		knownPool.AddCert(c)
	}
	verify := func(pool *x509.CertPool, at time.Time) ([][]*x509.Certificate, error) {
		return leaf.Verify(x509.VerifyOptions{
			DNSName: host, Roots: s.Roots, Intermediates: pool, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
	}
	split := func(paths [][]*x509.Certificate) (good, bad [][]*x509.Certificate) {
		for _, p := range paths {
			if compliant(p) {
				good = append(good, p)
			} else {
				bad = append(bad, p)
			}
		}
		return
	}
	finish := func(v Verdict, reason string) Analysis {
		a.Verdict, a.VerdictName, a.Reason = v, v.String(), reason
		return a
	}

	if _, err := verify(knownPool, now); err != nil {
		a.EvaluatedAt = now
		// Chrome fetches a missing intermediate from the leaf's AIA URL; this
		// service does not (it would let certificates steer our requests). So
		// an unknown authority is reported as incomplete, not as broken.
		var ua x509.UnknownAuthorityError
		if errors.As(err, &ua) {
			return finish(Incomplete, "the certificates served do not reach a Chrome root: an intermediate may be missing (Chrome may fetch it; other clients will fail) or the chain is not publicly trusted")
		}
		return finish(NotValidNow, "the chain does not validate today: "+err.Error())
	}

	// A leaf that expires before the deadline will be replaced first. Its
	// chain still shows what the replacement will get if nothing changes.
	at := deadline
	if !leaf.NotAfter.After(deadline) {
		at, a.Replaced = now, true
	}
	a.EvaluatedAt = at

	servedPaths, _ := verify(servedPool, at)
	for _, p := range servedPaths {
		a.ServedPaths = append(a.ServedPaths, s.describe(p))
	}
	good, bad := split(servedPaths)
	switch {
	case len(good) > 0 && len(bad) == 0:
		return finish(Pass, "every path through the served certificates avoids P-256 CA keys")
	case len(good) > 0:
		a.CompliantPath = s.describe(good[0])
		return finish(PassWarn, "a compliant path exists, but the served certificates also form a path through a P-256 CA key; remove the certificate that creates it")
	}
	knownPaths, _ := verify(knownPool, at)
	if kg, _ := split(knownPaths); len(kg) > 0 {
		a.CompliantPath = s.describe(kg[0])
		return finish(AtRisk, "a compliant path exists only through a certificate the server does not send; serve that path")
	}
	if len(servedPaths) == 0 && len(knownPaths) == 0 {
		return finish(Fail, "no path is valid on the deadline: a certificate in the chain expires first")
	}
	return finish(Fail, "every path includes a CA certificate with a P-256 key")
}
