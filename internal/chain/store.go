package chain

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

// Anchor is one trust anchor of the root store.
type Anchor struct {
	Cert        *x509.Certificate
	Constrained bool // the root store attaches constraints (for example an SCT date)
}

// Store is a root store plus the intermediates known to exist.
type Store struct {
	Name          string
	Version       int
	Roots         *x509.CertPool
	Anchors       map[[32]byte]Anchor
	Intermediates *x509.CertPool // disclosed intermediates (CCADB); may be empty
	Known         int            // how many intermediates were added
}

// NewStore builds a store from root certificates and known intermediates.
func NewStore(name string, version int, roots, intermediates []*x509.Certificate) *Store {
	s := &Store{Name: name, Version: version, Roots: x509.NewCertPool(),
		Anchors: map[[32]byte]Anchor{}, Intermediates: x509.NewCertPool()}
	for _, r := range roots {
		s.Roots.AddCert(r)
		s.Anchors[sha256.Sum256(r.Raw)] = Anchor{Cert: r}
	}
	for _, c := range intermediates {
		s.Intermediates.AddCert(c)
	}
	s.Known = len(intermediates)
	return s
}

var (
	reVersion = regexp.MustCompile(`(?m)^version_major:\s*(\d+)`)
	reAnchor  = regexp.MustCompile(`(?s)trust_anchors\s*\{(.*?)\n\}`)
	reSHA     = regexp.MustCompile(`sha256_hex:\s*"([0-9a-f]{64})"`)
	reConstr  = regexp.MustCompile(`\bconstraints\s*:?\s*\{`)
)

// LoadChrome parses the Chrome Root Store as published in the Chromium tree:
// root_store.certs (PEM) and root_store.textproto (the list of anchors and
// their constraints). Every PEM certificate must be listed as an anchor and
// every anchor must have a certificate.
func LoadChrome(certsPEM, textproto []byte) (*Store, error) {
	m := reVersion.FindSubmatch(textproto)
	if m == nil {
		return nil, fmt.Errorf("root store: no version_major")
	}
	version, _ := strconv.Atoi(string(m[1]))

	listed := map[[32]byte]bool{} // sha256 -> constrained
	for _, a := range reAnchor.FindAllSubmatch(textproto, -1) {
		h := reSHA.FindSubmatch(a[1])
		if h == nil {
			return nil, fmt.Errorf("root store: anchor without sha256_hex")
		}
		var key [32]byte
		if _, err := hex.Decode(key[:], h[1]); err != nil {
			return nil, err
		}
		listed[key] = reConstr.Match(a[1])
	}

	var roots []*x509.Certificate
	for rest := certsPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("root store: %w", err)
		}
		if _, ok := listed[sha256.Sum256(c.Raw)]; !ok {
			return nil, fmt.Errorf("root store: certificate %q is not a listed anchor", c.Subject)
		}
		roots = append(roots, c)
	}
	if len(roots) != len(listed) {
		return nil, fmt.Errorf("root store: %d anchors listed, %d certificates found", len(listed), len(roots))
	}
	s := NewStore("Chrome Root Store", version, roots, nil)
	for k, a := range s.Anchors {
		a.Constrained = listed[k]
		s.Anchors[k] = a
	}
	return s, nil
}

// ParseCertificatesPEM returns every certificate in a PEM bundle, skipping
// any text around the blocks.
func ParseCertificatesPEM(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out, nil
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(out)+1, err)
		}
		out = append(out, c)
	}
}

// AddKnown adds disclosed intermediates (the set K of the verdict
// definition). Only CA certificates valid at now are kept; it returns how
// many were added.
func (s *Store) AddKnown(certs []*x509.Certificate, now time.Time) int {
	n := 0
	for _, c := range certs {
		if !c.BasicConstraintsValid || !c.IsCA || now.Before(c.NotBefore) || now.After(c.NotAfter) {
			continue
		}
		s.Intermediates.AddCert(c)
		n++
	}
	s.Known += n
	return n
}
