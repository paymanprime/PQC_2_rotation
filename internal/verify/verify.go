// Package verify runs verifier-lite on a change before anyone merges it:
// V1 (applies cleanly), V7 (chain policy holds) and V8 (rolls back exactly).
// Here V7 issues from an in-process lab CA whose hierarchy mirrors the
// catalogue entry for the finding's CA; in the certificate lab the same
// check runs against step-ca and the real client in a container.
package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/template"
)

type Result struct {
	Property string `json:"property"`
	Pass     bool   `json:"pass"`
	Detail   string `json:"detail"`
	// Advisory results are reported but do not withhold the change (V4).
	Advisory bool `json:"advisory,omitempty"`
}

// maxLines is the most lines a template may change in the file it edits,
// per client. Anything more fails V1's scope check.
var maxLines = map[string][2]int{ // removed, added
	"certbot": {2, 2}, "acme.sh": {1, 1}, "lego": {1, 1}, "cert-manager": {3, 4},
	"caddy": {1, 4}, "traefik": {1, 1}, "acm-cloudformation": {1, 1}, "acm-terraform": {2, 40},
}

// V1 applies the change to a copy of the tree, re-runs the collectors and
// checks that the finding now has the target key type, set explicitly, and
// that the diff stays within the template's scope.
func V1(root string, c template.Change, subject string) Result {
	r := Result{Property: "V1 applies cleanly"}
	if len(c.Files) == 0 {
		r.Pass, r.Detail = true, "no files: the change is a command sequence, checked in the lab"
		return r
	}
	tmp, err := os.MkdirTemp("", "v1-")
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	defer os.RemoveAll(tmp)
	if err := copyTree(root, tmp); err != nil {
		r.Detail = err.Error()
		return r
	}
	for _, f := range c.Files {
		rm, add := Changed(f.Before, f.After)
		lim := maxLines[c.Client]
		if rm > lim[0] || add > lim[1] || rm+add == 0 {
			r.Detail = fmt.Sprintf("%s: %d lines removed, %d added; template scope allows %d and %d", f.Path, rm, add, lim[0], lim[1])
			return r
		}
		if err := os.WriteFile(filepath.Join(tmp, f.Path), []byte(f.After), 0o644); err != nil {
			r.Detail = err.Error()
			return r
		}
	}
	res, err := collect.Scan(tmp)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	if len(res.Skipped) > 0 {
		r.Detail = "collector could not read the edited file: " + strings.Join(res.Skipped, "; ")
		return r
	}
	want := subject
	if c.Client == "acm-terraform" {
		want = subject + "_" + strings.ReplaceAll(c.Target, "ec", "p")
	}
	for _, f := range res.Findings {
		if f.Client == c.Client && f.File == c.Files[0].Path && f.Subject == want {
			if f.KeyType != c.Target || f.KeyFrom != "explicit" {
				r.Detail = fmt.Sprintf("after the change the collector reads %s (%s), want %s", f.KeyType, f.KeyFrom, c.Target)
				return r
			}
			if c.Client == "acm-terraform" && f.Meta["used_by"] == "" {
				r.Detail = "no listener uses the replacement certificate"
				return r
			}
			r.Pass, r.Detail = true, fmt.Sprintf("re-read as %s; diff within scope", f.KeyType)
			return r
		}
	}
	r.Detail = "finding " + want + " not found after the change"
	return r
}

// V8 applies the change to a copy of the tree, applies the rollback, and
// compares every file byte for byte with the original on disk. It also asks
// remake to build the change again on the changed tree: a correct template
// then has nothing left to do (idempotence).
func V8(root string, c template.Change, remake func(changedRoot string) (template.Change, error)) Result {
	r := Result{Property: "V8 rolls back exactly"}
	if len(c.Files) == 0 {
		r.Pass, r.Detail = true, "no files: the rollback is the inverse command sequence, rehearsed in the lab"
		return r
	}
	tmp, err := os.MkdirTemp("", "v8-")
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	defer os.RemoveAll(tmp)
	if err := copyTree(root, tmp); err != nil {
		r.Detail = err.Error()
		return r
	}
	for _, f := range c.Files {
		baseline, err := os.ReadFile(filepath.Join(root, f.Path))
		if err != nil || string(baseline) != f.Before {
			r.Detail = f.Path + ": the change did not capture the baseline exactly"
			return r
		}
		if err := os.WriteFile(filepath.Join(tmp, f.Path), []byte(f.After), 0o644); err != nil {
			r.Detail = err.Error()
			return r
		}
	}
	if remake != nil {
		again, err := remake(tmp)
		if err != nil {
			r.Detail = "re-applying: " + err.Error()
			return r
		}
		for i, f := range again.Files {
			if f.After != c.Files[i].After {
				r.Detail = f.Path + ": applying the change twice is not the same as once"
				return r
			}
		}
	}
	for _, f := range c.Files {
		p := filepath.Join(tmp, f.Path)
		if err := os.WriteFile(p, []byte(f.Before), 0o644); err != nil {
			r.Detail = err.Error()
			return r
		}
		back, _ := os.ReadFile(p)
		baseline, _ := os.ReadFile(filepath.Join(root, f.Path))
		if string(back) != string(baseline) {
			r.Detail = f.Path + ": rollback differs from the baseline"
			return r
		}
	}
	r.Pass, r.Detail = true, "rollback is byte-identical to the baseline; applying the change again changes nothing"
	return r
}

// Lab is an in-process CA hierarchy: one P-384 root, with ECDSA P-256,
// ECDSA P-384 and RSA issuing CAs. A profile chooses which issuing CA serves
// each key family, mirroring what the catalogue says the real CA does.
type Lab struct {
	Root   *x509.Certificate
	issuer map[string]issuer // "p256", "p384", "rsa"
	Store  *chain.Store
}

type issuer struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func NewLab() (*Lab, error) {
	now := time.Now()
	rk, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	root, err := mk(&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lab Root P384"},
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, nil, rk.Public(), rk)
	if err != nil {
		return nil, err
	}
	l := &Lab{Root: root, issuer: map[string]issuer{}}
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	krsa, _ := rsa.GenerateKey(rand.Reader, 3072)
	for i, x := range []struct {
		id  string
		key crypto.Signer
	}{{"p256", k256}, {"p384", k384}, {"rsa", krsa}} {
		c, err := mk(&x509.Certificate{SerialNumber: big.NewInt(int64(10 + i)), Subject: pkix.Name{CommonName: "Lab Issuing " + x.id},
			NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign}, root, x.key.Public(), rk)
		if err != nil {
			return nil, err
		}
		l.issuer[x.id] = issuer{c, x.key}
	}
	l.Store = chain.NewStore("lab", 1, []*x509.Certificate{root}, nil)
	return l, nil
}

func mk(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// Issue makes a leaf of keyType for name, from the issuing CA that the
// catalogue entry for this CA and family implies.
func (l *Lab) Issue(e catalogue.Entry, keyType, name string) ([]*x509.Certificate, error) {
	var pub crypto.PublicKey
	switch keyType {
	case "ec256":
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pub = k.Public()
	case "ec384":
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		pub = k.Public()
	case "rsa2048", "rsa3072", "rsa4096":
		bits := map[string]int{"rsa2048": 2048, "rsa3072": 3072, "rsa4096": 4096}[keyType]
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, err
		}
		pub = k.Public()
	default:
		return nil, fmt.Errorf("lab cannot issue %s", keyType)
	}
	iss := l.issuer["p384"]
	switch {
	case strings.HasPrefix(keyType, "rsa"):
		iss = l.issuer["rsa"]
	case e.Status == catalogue.Affected:
		iss = l.issuer["p256"]
	}
	now := time.Now()
	leaf, err := mk(&x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 90), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, iss.cert, pub, iss.key)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{leaf, iss.cert}, nil
}

// V7 issues under the old and the new settings. The old settings must
// reproduce the problem when the catalogue says the CA is affected (so the
// lab is faithful); the new settings must pass, with the target leaf key.
func V7(l *Lab, cat *catalogue.Catalogue, ca, from, target, name string, deadline time.Time) Result {
	r := Result{Property: "V7 chain policy holds"}
	now := time.Now()
	before := cat.Lookup(ca, from)
	if before.Status == catalogue.Affected {
		old, err := l.Issue(before, from, name)
		if err != nil {
			r.Detail = err.Error()
			return r
		}
		if a := l.Store.Analyze(name, old, now, deadline); a.Verdict == chain.Pass {
			r.Detail = "the lab does not reproduce the problem under the old settings"
			return r
		}
	}
	after := cat.Lookup(ca, target)
	chainNew, err := l.Issue(after, target, name)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	a := l.Store.Analyze(name, chainNew, now, deadline)
	if a.Verdict != chain.Pass {
		r.Detail = "new settings: " + a.VerdictName + ": " + a.Reason
		return r
	}
	if got := collect.LeafKey(chainNew[0]); got != target {
		r.Detail = "leaf key " + got + ", want " + target
		return r
	}
	r.Pass = true
	r.Detail = "lab issuance with " + target + " passes at the deadline"
	if after.Status == catalogue.Unknown {
		r.Detail += "; this CA is not yet measured, so only the post-merge probe proves the real chain"
	}
	return r
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}
