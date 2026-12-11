// Package collect finds where a certificate's key type, CA and renewal rule
// are decided: ACME client configuration, ACM certificates in Terraform,
// CloudFormation and the API, and certificate files on disk. Each collector
// is a parser with fixtures, not a text search; every finding carries the
// file and line it came from.
package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/deadline"
)

// Finding is one certificate whose issuance some file controls.
type Finding struct {
	ID             string            `json:"id"`
	Client         string            `json:"client"`
	File           string            `json:"file"`
	Line           int               `json:"line"` // line of the key-type setting, or of the object when defaulted
	Subject        string            `json:"subject"`
	KeyType        string            `json:"key_type"` // ec256, ec384, ec521, rsa2048, rsa3072, rsa4096, rsa8192, ed25519, unknown
	KeyFrom        string            `json:"key_from"` // "explicit" or "default: ..."
	CA             string            `json:"ca"`       // ACME directory URL, "amazon", or issuer name for files
	PreferredChain string            `json:"preferred_chain,omitempty"`
	Renewal        deadline.Policy   `json:"-"`
	RenewalRule    string            `json:"renewal"`
	NotBefore      time.Time         `json:"not_before,omitzero"`
	NotAfter       time.Time         `json:"not_after,omitzero"`
	Notes          []string          `json:"notes,omitempty"`
	Meta           map[string]string `json:"meta,omitempty"`
}

func (f *Finding) finish() {
	h := sha256.Sum256([]byte(f.Client + "\x00" + f.File + "\x00" + f.Subject))
	f.ID = hex.EncodeToString(h[:4])
	f.RenewalRule = f.Renewal.Source
}

const (
	LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"
	ZeroSSL     = "https://acme.zerossl.com/v2/DV90"
)

// Result is a scan of one tree.
type Result struct {
	Findings []Finding `json:"findings"`
	Skipped  []string  `json:"skipped,omitempty"` // files a collector recognised but could not read
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".terraform": true, ".autopilot": true}

// Scan walks root and runs every collector on the files it recognises.
func Scan(root string) (Result, error) {
	var res Result
	certManagerIssuers := map[string]string{} // issuer name -> ACME server, from Issuer and ClusterIssuer documents
	type pending struct {
		path string
		data string
	}
	var files []pending
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 2<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil || isBinary(b) {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		files = append(files, pending{rel, string(b)})
		if isYAML(path) && strings.Contains(string(b), "cert-manager.io") {
			for k, v := range certManagerServers(string(b)) {
				certManagerIssuers[k] = v
			}
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	for _, f := range files {
		var found []Finding
		var problem error
		name := filepath.Base(f.path)
		switch {
		case strings.HasSuffix(name, ".conf") && strings.Contains(f.data, "[renewalparams]"):
			found, problem = Certbot(f.path, f.data)
		case strings.HasSuffix(name, ".conf") && strings.Contains(f.data, "Le_Domain="):
			found, problem = AcmeSh(f.path, f.data)
		case strings.HasPrefix(name, "Caddyfile"):
			found = Caddyfile(f.path, f.data)
		case strings.HasSuffix(name, ".tf"):
			found = Terraform(f.path, f.data)
		case isYAML(f.path) && strings.Contains(f.data, "cert-manager.io") && strings.Contains(f.data, "kind: Certificate"):
			found = CertManager(f.path, f.data, certManagerIssuers)
		case isCloudFormation(f.path, f.data):
			found, problem = CloudFormation(f.path, f.data)
		case strings.HasPrefix(name, "traefik.") || strings.Contains(strings.ToLower(f.data), "certificatesresolvers"):
			found = Traefik(f.path, f.data)
		case isCertFile(name, f.data):
			found = CertFile(f.path, f.data)
		}
		if strings.Contains(f.data, "lego") {
			found = append(found, Lego(f.path, f.data)...)
		}
		if problem != nil {
			res.Skipped = append(res.Skipped, f.path+": "+problem.Error())
		}
		for i := range found {
			found[i].finish()
		}
		res.Findings = append(res.Findings, found...)
	}
	sort.Slice(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return res, nil
}

func isBinary(b []byte) bool {
	n := min(len(b), 8000)
	for _, c := range b[:n] {
		if c == 0 {
			return true
		}
	}
	return false
}

func isYAML(p string) bool {
	e := strings.ToLower(filepath.Ext(p))
	return e == ".yaml" || e == ".yml"
}

func isCloudFormation(p, data string) bool {
	e := strings.ToLower(filepath.Ext(p))
	if e != ".json" && e != ".yaml" && e != ".yml" && e != ".template" {
		return false
	}
	return strings.Contains(data, "AWSTemplateFormatVersion") || strings.Contains(data, "AWS::CertificateManager::Certificate")
}

func isCertFile(name, data string) bool {
	e := strings.ToLower(filepath.Ext(name))
	return (e == ".pem" || e == ".crt" || e == ".cer") && strings.Contains(data, "BEGIN CERTIFICATE")
}

// lineOf returns the 1-based line of byte offset off in s.
func lineOf(s string, off int) int { return strings.Count(s[:off], "\n") + 1 }

// rsaKey normalises an RSA size.
func rsaKey(bits string) string {
	switch strings.TrimSpace(bits) {
	case "2048", "3072", "4096", "8192":
		return "rsa" + strings.TrimSpace(bits)
	}
	return "unknown"
}
