// Package scanjob is what runs inside the scan sandbox: one repository
// archive in, findings and verified changes out. The sandbox has no
// credentials and no route to the internet; it receives the archive and
// returns its result through short-lived storage links. File contents leave
// it only as the new content of files it proposes to change, which go into
// the customer's own pull request, and as the one file a person asked the
// planner to fix (Input.Extract), which goes to the model gateway redacted;
// stored diffs are redacted.
package scanjob

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/datakeys"
	"github.com/paymanprime/rotation_pqc/internal/fetch"
	"github.com/paymanprime/rotation_pqc/internal/gcp"
	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/pki"
	"github.com/paymanprime/rotation_pqc/internal/queue"
	"github.com/paymanprime/rotation_pqc/internal/redact"
	"github.com/paymanprime/rotation_pqc/internal/template"
	"github.com/paymanprime/rotation_pqc/internal/tokenkey"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

// Input is what the platform knows about the build that runs the code,
// from probes and earlier answers; zero values mean unknown.
type Input struct {
	Now     time.Time
	Margin  time.Duration
	OpenSSL kex.OpenSSLVersion
	SSH     kex.SSHVersion
	Go      [2]int // the Go toolchain that builds the code, when a person told us
	Limits  fetch.Limits
	// Overrides replaces existing files after extraction: the planner's
	// re-scan of an agent's edit. Paths are relative and must name regular
	// files the archive already has.
	Overrides map[string]string `json:"overrides,omitempty"`
	// Extract names files whose contents the result returns (as scanned,
	// after overrides), at most MaxExtract bytes each: the planner reads the
	// finding's file this way, so the worker never unpacks an archive.
	Extract []string `json:"extract,omitempty"`
}

// MaxExtract bounds a file the scan returns; MaxOverride one it accepts.
const (
	MaxExtract  = 256 << 10
	MaxOverride = 256 << 10
)

type Finding struct {
	FID     string     `json:"fid"`
	Surface string     `json:"surface"` // cert, tls, ssh, token
	Rule    string     `json:"rule"`
	Client  string     `json:"client"`
	File    string     `json:"file"`
	Line    int        `json:"line"`
	Subject string     `json:"subject"`
	Current string     `json:"current"`
	Target  string     `json:"target,omitempty"`
	Status  string     `json:"status"`
	Due     *time.Time `json:"due,omitempty"`
	Reason  string     `json:"reason,omitempty"`
	Check   string     `json:"check,omitempty"`
}

type File struct {
	Path         string `json:"path"`
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
	After        string `json:"after"` // new content, for the pull request only
	Diff         string `json:"diff"`  // redacted
}

type Change struct {
	FID      string          `json:"fid"`
	Template string          `json:"template"`
	Server   string          `json:"server,omitempty"` // for key exchange, the version whose lab run must stand behind the template
	Target   string          `json:"target"`
	Files    []File          `json:"files"`
	Commands []string        `json:"commands,omitempty"`
	Notes    []string        `json:"notes,omitempty"`
	Results  []verify.Result `json:"results"`
	Pass     bool            `json:"pass"`
}

type Result struct {
	Archive   fetch.Report      `json:"archive"`
	Findings  []Finding         `json:"findings"`
	Changes   []Change          `json:"changes"`
	Problems  []string          `json:"problems,omitempty"`
	PKI       *pki.Graph        `json:"pki,omitempty"`       // the internal PKI the repository describes, if any
	Extracted map[string]string `json:"extracted,omitempty"` // the files Input.Extract named
}

// MaxResultBytes bounds what a sandbox may return.
const MaxResultBytes = 8 << 20

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func file(path, before, after string) File {
	d, _ := redact.String(verify.Unified(path, before, after))
	return File{Path: path, BeforeSHA256: sum(before), AfterSHA256: sum(after), After: after, Diff: d}
}

// Run extracts the archive and runs every collector, template and offline
// check.
func Run(archive io.Reader, in Input) (Result, error) {
	var res Result
	if in.Limits.MaxFiles == 0 {
		in.Limits = fetch.Default
	}
	dir, err := os.MkdirTemp("", "scan-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(dir)
	res.Archive, err = fetch.Extract(archive, dir, in.Limits)
	if err != nil {
		return res, err
	}
	for _, p := range sortedKeys(in.Overrides) {
		f, err := regular(dir, p)
		if err != nil {
			return res, fmt.Errorf("override %q: %w", p, err)
		}
		if len(in.Overrides[p]) > MaxOverride {
			return res, fmt.Errorf("override %q: larger than %d bytes", p, MaxOverride)
		}
		if err := os.WriteFile(f, []byte(in.Overrides[p]), 0o644); err != nil {
			return res, err
		}
	}
	if err := scanDir(dir, in, &res); err != nil {
		return res, err
	}
	for _, p := range in.Extract {
		f, err := regular(dir, p)
		if err != nil {
			res.Problems = append(res.Problems, fmt.Sprintf("extract %q: %v", p, err))
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil || len(b) > MaxExtract {
			res.Problems = append(res.Problems, fmt.Sprintf("extract %q: unreadable or larger than %d bytes", p, MaxExtract))
			continue
		}
		if res.Extracted == nil {
			res.Extracted = map[string]string{}
		}
		res.Extracted[p] = string(b)
	}
	return res, nil
}

// regular resolves a relative path to a regular file inside dir. Links are
// refused, as the extractor refuses them, so nothing outside dir is read or
// written.
func regular(dir, p string) (string, error) {
	if p == "" || path.Clean(p) != p || path.IsAbs(p) || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, "\\") {
		return "", errors.New("not a clean relative path")
	}
	f := filepath.Join(dir, filepath.FromSlash(p))
	cur := dir
	for _, part := range strings.Split(p, "/") {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", errors.New("no such file in the archive")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("a link")
		}
	}
	if fi, _ := os.Lstat(f); !fi.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	return f, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ScanDir runs every collector, template and offline check on an
// unpacked tree (the corpus harness uses it directly).
func ScanDir(dir string, in Input) (Result, error) {
	var res Result
	return res, scanDir(dir, in, &res)
}

func scanDir(dir string, in Input, res *Result) error {
	if err := certs(dir, in, res); err != nil {
		return err
	}
	keyExchange(dir, in, res)
	tokenKeys(dir, res)
	pkiGraph(dir, res)
	googleCloud(dir, res)
	dataKeys(dir, res)
	return nil
}

// RotateValues is said of every committed ciphertext: re-encrypting it is
// not enough (Stage 6 report, Section 4.2).
const RotateValues = "The values it protects must change too: the old ciphertext stays readable in the repository's history."

// dataKeys adds asymmetric data-encryption keys and committed ciphertexts
// (S6.2): SOPS, age, Sealed Secrets, JWK sets and KMS keys in Terraform.
func dataKeys(dir string, res *Result) {
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == "testdata" || d.Name() == ".terraform" || d.Name() == "node_modules" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		ext := strings.ToLower(filepath.Ext(name))
		interesting := name == ".sops.yaml" || name == ".sops.yml" || ext == ".age" || strings.Contains(strings.ToLower(name), "recipients") ||
			ext == ".yaml" || ext == ".yml" || ext == ".json" || ext == ".tf" || ext == ".env" || ext == ".ini"
		if !interesting {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 2<<20 {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		src := string(b)
		var fs []datakeys.Finding
		switch {
		case name == ".sops.yaml" || name == ".sops.yml":
			fs = datakeys.SOPSConfig(rel, src)
		case ext == ".age":
			fs = datakeys.AgeFile(rel, b)
		case strings.Contains(strings.ToLower(name), "recipients"):
			fs = datakeys.AgeRecipients(rel, src)
		case ext == ".tf":
			fs = datakeys.Terraform(rel, src)
		default:
			fs = append(datakeys.SOPSFile(rel, src), datakeys.SealedSecrets(rel, src)...)
			if ext == ".json" && strings.Contains(src, `"keys"`) {
				fs = append(fs, datakeys.JWKS(rel, src)...)
			}
		}
		for _, f := range fs {
			status, reason := f.Status, f.Reason
			if status == "fail" {
				// A recipient that does not decode: sops refuses it, so
				// nothing can move until the configuration is fixed.
				status = "blocked"
			}
			if f.RotatePlaintext {
				if reason = strings.TrimSuffix(strings.TrimSpace(reason), "."); reason != "" {
					reason += ". "
				}
				reason += RotateValues
			}
			res.Findings = append(res.Findings, Finding{FID: "d" + sum(f.File + "\x00" + f.Subject + "\x00" + f.Rule)[:8], Surface: "data", Rule: f.Rule, Client: f.Exposure,
				File: f.File, Line: f.Line, Subject: f.Subject, Current: f.Current, Target: f.Target, Status: status, Reason: reason})
		}
		return nil
	})
}

// googleCloud adds the Google Cloud signing and CA inventory (S5.5): Cloud
// KMS signing keys, CA Service authorities and Certificate Manager issuance
// configurations declared in Terraform. The SSL policies are key-exchange
// findings (kex.GCPSSLPolicy), with a template.
func googleCloud(dir string, res *Result) {
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == "testdata" || d.Name() == ".terraform" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".tf") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 2<<20 {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		for _, f := range gcp.Terraform(filepath.ToSlash(rel), string(b)) {
			res.Findings = append(res.Findings, Finding{FID: "g" + sum(f.File + "\x00" + f.Subject)[:8], Surface: "sign", Rule: f.Rule, Client: "gcp-terraform",
				File: f.File, Line: f.Line, Subject: f.Subject, Current: f.Current, Target: f.Target, Status: f.Status, Reason: f.Reason})
		}
		return nil
	})
}

// pkiGraph collects the internal PKI the repository describes (S4.1). A CA
// whose key is not post-quantum is a finding; the move itself is a
// playbook the board starts, not a pull request from the scan.
func pkiGraph(dir string, res *Result) {
	g := pki.Collect(dir)
	if len(g.Issuers)+len(g.Anchors)+len(g.Channels)+len(g.Workloads) == 0 {
		return
	}
	res.PKI = &g
	d := pki.Choose(g)
	for _, is := range g.Issuers {
		target := d.Alg
		switch {
		case d.Interim && (is.KeyAlg == "P-384" || is.KeyAlg == "P-521"):
			target = "ML-DSA, when the blockers clear"
		case d.Interim:
			target += " (interim)"
		}
		if is.Kind == "vault-role" {
			continue // a role issues from a mount; the mount is the CA
		}
		f := Finding{FID: "pki:" + is.ID, Surface: "pki", Rule: "pki.ca.quantum-vulnerable", Client: is.Kind, File: is.File, Line: is.Line,
			Subject: is.ID, Current: is.KeyAlg, Target: target, Status: "quantum-vulnerable",
			Reason: "a CA signing with " + is.KeyAlg + " can be forged once a quantum computer can break it; the playbook moves its relying parties to a new hierarchy without rejecting a valid certificate",
			Check:  "Start a move from the PKI page: " + d.Reason + "."}
		switch {
		case pki.QuantumSafe(is.KeyAlg):
			f.Rule, f.Status, f.Reason = "pki.ca.post-quantum", "compliant", "the CA's key is ML-DSA"
		case is.KeyAlg == "unknown" || is.KeyAlg == "n/a" || is.KeyAlg == "":
			f.Rule, f.Status, f.Current = "pki.ca.key-unknown", "unknown", "unknown"
			f.Reason = "the CA's key is not in the repository (a secret, a key store or an HSM); the board asks for its certificate when a move starts"
		}
		res.Findings = append(res.Findings, f)
	}
}

// tokenKeys reports the token-signing keys published in JSON Web Key Sets:
// weak ones to replace now, the rest to rotate on schedule. Rotation is a
// staged procedure the board starts, not a pull request from the scan.
func tokenKeys(dir string, res *Result) {
	for _, f := range tokenkey.Collect(dir) {
		b, _ := os.ReadFile(filepath.Join(dir, f.File))
		line := 1
		if i := strings.Index(string(b), `"`+f.Kid+`"`); f.Kid != "" && i >= 0 {
			line += strings.Count(string(b[:i]), "\n")
		}
		cur := f.Kty
		if f.Bits > 0 {
			cur = fmt.Sprintf("%s %d", f.Kty, f.Bits)
		}
		if f.Alg != "" {
			cur += " " + f.Alg
		}
		kid := f.Kid
		if kid == "" {
			kid = "(no kid)"
		}
		status := f.Status
		if status == "post-quantum" {
			status = "compliant" // an ML-DSA key (AKP): nothing to do; it stays in the inventory and the CBOM
		}
		res.Findings = append(res.Findings, Finding{FID: "token:" + f.File + ":" + kid, Surface: "token", Rule: "token.key." + f.Status,
			Client: "jwks", File: f.File, Line: line, Subject: "kid " + kid, Current: cur, Status: status, Reason: f.Reason,
			Check: "Rotate it from the Rollouts page: the schedule publishes the new key, switches signers at t0 + C and removes the old key at t1 + W + L + S."})
	}
}

func certs(dir string, in Input, res *Result) error {
	scan, err := collect.Scan(dir)
	if err != nil {
		return err
	}
	res.Problems = append(res.Problems, scan.Skipped...)
	items := queue.Build(catalogue.Seed(), scan.Findings, queue.Options{Now: in.Now, Margin: in.Margin})
	var lab *verify.Lab
	for _, it := range items {
		f := it.Finding
		out := Finding{FID: f.ID, Surface: "cert", Rule: "cert.chain." + it.Status, Client: f.Client, File: f.File, Line: f.Line,
			Subject: f.Subject, Current: f.KeyType, Target: it.Target, Status: it.Status, Reason: it.Reason}
		if !it.Due.IsZero() {
			d := it.Due
			out.Due = &d
		}
		res.Findings = append(res.Findings, out)
		if it.Status != "renewal-will-fail" && it.Status != "affected" {
			continue
		}
		ch, err := template.Make(dir, it)
		if err != nil {
			res.Problems = append(res.Problems, fmt.Sprintf("%s: %v", f.ID, err))
			continue
		}
		if lab == nil {
			if lab, err = verify.NewLab(); err != nil {
				return err
			}
		}
		name := strings.Split(f.Subject, ",")[0]
		if !strings.Contains(name, ".") {
			name = "lab.example.test"
		}
		results := []verify.Result{
			verify.V1(dir, ch, f.Subject),
			verify.V7(lab, catalogue.Seed(), f.CA, f.KeyType, ch.Target, name, catalogue.Chrome),
			verify.V8(dir, ch, nil),
		}
		c := Change{FID: f.ID, Template: "cert/" + f.Client + "@" + ch.Template, Target: ch.Target, Commands: ch.Commands, Notes: ch.Notes, Results: results, Pass: true}
		for _, fe := range ch.Files {
			c.Files = append(c.Files, file(fe.Path, fe.Before, fe.After))
		}
		for _, r := range results {
			c.Pass = c.Pass && r.Pass
		}
		res.Changes = append(res.Changes, c)
	}
	return nil
}

// keyExchange runs the kex collectors; for each change it checks V1 (the
// collector, run again on the edited tree, no longer reports the finding)
// and V8 (restoring the file gives back the same finding, byte for byte).
func keyExchange(dir string, in Input, res *Result) {
	type edit func(root string, f kex.Finding) (kex.Edit, error)
	var all []kex.Finding
	editors := map[string]edit{"nginx": kex.NginxEdit, "elb-terraform": kex.ELBTerraformEdit, "sshd": kex.SSHDEdit,
		"go-mod": kex.GoModuleEdit, "go-source": kex.GoSourceEdit, "go-godebug": kex.GoSourceEdit, "go-env": kex.GoEnvEdit,
		"haproxy": kex.ListEdit, "apache": kex.ListEdit, "gcp-terraform": kex.GCPSSLPolicyEdit}
	collectAll := func(root string) []kex.Finding {
		var fs []kex.Finding
		// The google provider's version decides whether ENABLED can be written.
		googleProvider := ""
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".tf") && googleProvider == "" {
				if b, err := os.ReadFile(p); err == nil && len(b) < 2<<20 {
					googleProvider = kex.GCPProviderConstraint(string(b))
				}
			}
			return nil
		})
		n, problems, _ := kex.Nginx(root, in.OpenSSL)
		fs = append(fs, n...)
		if root == dir {
			res.Problems = append(res.Problems, problems...)
		}
		fs = append(fs, kex.SSHD(root, in.SSH)...)
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == "vendor" || d.Name() == "testdata" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			info, _ := d.Info()
			if info == nil || info.Size() > 2<<20 {
				return nil
			}
			b, _ := os.ReadFile(p)
			src := string(b)
			switch name := d.Name(); {
			case strings.HasSuffix(name, ".tf"):
				fs = append(fs, kex.ELBTerraform(rel, src)...)
				fs = append(fs, kex.GCPSSLPolicy(rel, src, googleProvider)...)
			case (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".json")) && strings.Contains(src, "AWS::ElasticLoadBalancingV2::Listener"):
				fs = append(fs, kex.ELBCloudFormation(rel, src)...)
			case name == "go.mod":
				// Only the main module's go line sets a binary's GODEBUG
				// defaults; a library's go.mod does not reach its users.
				if !hasMainPackage(filepath.Dir(p)) {
					return nil
				}
				dock, _ := os.ReadFile(filepath.Join(filepath.Dir(p), "Dockerfile"))
				fs = append(fs, kex.GoModule(rel, src, kex.GoToolchain(src, string(dock), in.Go))...)
			case strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go"):
				mod, dock := moduleOf(root, filepath.Dir(p))
				fs = append(fs, kex.GoSource(rel, src, kex.GoToolchain(mod, dock, in.Go))...)
			case strings.HasSuffix(name, ".cfg") && strings.Contains(src, "bind") && strings.Contains(src, "curves"):
				fs = append(fs, kex.HAProxy(rel, src, in.OpenSSL)...)
			case strings.HasSuffix(name, ".conf") && strings.Contains(src, "SSLOpenSSLConfCmd"):
				fs = append(fs, kex.Apache(rel, src, in.OpenSSL)...)
			case name == "Caddyfile" || strings.HasSuffix(name, ".caddyfile"):
				fs = append(fs, kex.Caddy(rel, src)...)
			case (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) && strings.Contains(src, "ecdh_curves"):
				fs = append(fs, kex.Envoy(rel, src)...)
				fs = append(fs, kex.GoEnv(rel, src)...)
			case strings.HasPrefix(name, "Dockerfile") || strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml"):
				fs = append(fs, kex.GoEnv(rel, src)...)
				fs = append(fs, kex.IngressNginx(rel, src)...)
			}
			return nil
		})
		return fs
	}
	all = collectAll(dir)
	for _, f := range all {
		res.Findings = append(res.Findings, Finding{FID: f.ID, Surface: f.Surface, Rule: f.Rule, Client: f.Client, File: f.File, Line: f.Line,
			Subject: f.Subject, Current: f.Current, Target: f.Target, Status: string(f.Status), Reason: f.Reason, Check: f.Check})
		ed := editors[f.Client]
		if f.Status != kex.Change || ed == nil {
			continue
		}
		e, err := ed(dir, f)
		if err != nil {
			res.Problems = append(res.Problems, fmt.Sprintf("%s: %v", f.ID, err))
			continue
		}
		c := Change{FID: f.ID, Template: "kex/" + f.Client + "@1", Server: serverOf(dir, f, in), Target: f.Target,
			Files: []File{file(e.Path, e.Before, e.After)}, Pass: true}
		c.Results = []verify.Result{kexV1(dir, f, e, collectAll), kexV8(dir, f, e, collectAll)}
		for _, r := range c.Results {
			c.Pass = c.Pass && r.Pass
		}
		res.Changes = append(res.Changes, c)
	}
}

func withEdit(dir string, e kex.Edit, fn func(root string)) error {
	p := filepath.Join(dir, e.Path)
	if err := os.WriteFile(p, []byte(e.After), 0o600); err != nil {
		return err
	}
	defer os.WriteFile(p, []byte(e.Before), 0o600)
	fn(dir)
	return nil
}

func kexV1(dir string, f kex.Finding, e kex.Edit, collectAll func(string) []kex.Finding) verify.Result {
	r := verify.Result{Property: "V1 applies cleanly"}
	rm, add := verify.Changed(e.Before, e.After)
	if rm > 2 || add > 2 {
		r.Detail = fmt.Sprintf("%d lines removed, %d added: outside the template's scope", rm, add)
		return r
	}
	var after []kex.Finding
	withEdit(dir, e, func(root string) { after = collectAll(root) })
	for _, g := range after {
		if g.File == f.File && g.Subject == f.Subject && g.Status != kex.Compliant {
			r.Detail = "after the change the collector still reports " + g.Rule
			return r
		}
	}
	r.Pass, r.Detail = true, fmt.Sprintf("re-read: %s is now compliant; %d line(s) changed", f.Subject, max(rm, add))
	return r
}

func kexV8(dir string, f kex.Finding, e kex.Edit, collectAll func(string) []kex.Finding) verify.Result {
	r := verify.Result{Property: "V8 rolls back exactly"}
	var again []kex.Finding
	withEdit(dir, e, func(root string) {})
	b, _ := os.ReadFile(filepath.Join(dir, e.Path))
	if string(b) != e.Before {
		r.Detail = "restoring the file did not give back the original bytes"
		return r
	}
	again = collectAll(dir)
	for _, g := range again {
		if g.ID == f.ID && g.Status == f.Status && g.Current == f.Current {
			r.Pass, r.Detail = true, "rollback is byte-identical and the finding returns unchanged"
			return r
		}
	}
	r.Detail = "after rollback the original finding is not found again"
	return r
}

// Encode writes the result, refusing one larger than MaxResultBytes.
func Encode(w io.Writer, r Result) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(b) > MaxResultBytes {
		return fmt.Errorf("result of %d bytes exceeds the limit", len(b))
	}
	_, err = w.Write(b)
	return err
}

// serverOf names the server version a key-exchange change depends on, in
// the form lab runs use: "openssl 3.5", "openssh 9.6", "go 1.24", or for a
// load balancer the policy pair. "unknown" when the repository and the
// answers do not say.
func serverOf(dir string, f kex.Finding, in Input) string {
	switch f.Client {
	case "nginx", "haproxy", "apache":
		if in.OpenSSL.Known {
			return fmt.Sprintf("openssl %d.%d", in.OpenSSL.Major, in.OpenSSL.Minor)
		}
	case "sshd":
		if in.SSH.Known {
			return fmt.Sprintf("openssh %d.%d", in.SSH.Major, in.SSH.Minor)
		}
	case "elb-terraform", "elb-cloudformation":
		return "elb " + f.Current + " -> " + f.Target
	case "go-mod", "go-source", "go-godebug":
		mod, dock := moduleOf(dir, filepath.Dir(filepath.Join(dir, f.File)))
		return kex.GoToolchain(mod, dock, in.Go).String()
	case "go-env":
		// A Dockerfile names its own build; a manifest names none.
		b, _ := os.ReadFile(filepath.Join(dir, f.File))
		v := kex.DockerGoVersion(string(b))
		if v[0] == 0 {
			v = in.Go
		}
		if v[0] != 0 {
			return fmt.Sprintf("go %d.%d", v[0], v[1])
		}
	}
	return "unknown"
}

// moduleOf returns the go.mod of the module that holds dir and the
// Dockerfile beside it, reading upward no further than root.
func moduleOf(root, dir string) (goMod, dockerfile string) {
	for d := dir; ; d = filepath.Dir(d) {
		if b, err := os.ReadFile(filepath.Join(d, "go.mod")); err == nil {
			dock, _ := os.ReadFile(filepath.Join(d, "Dockerfile"))
			return string(b), string(dock)
		}
		if d == root || len(d) <= len(root) || filepath.Dir(d) == d {
			return "", ""
		}
	}
}

// hasMainPackage reports whether the module rooted at dir has a main
// package outside vendor, testdata and nested modules.
func hasMainPackage(dir string) bool {
	found := false
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if found {
			return filepath.SkipAll
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != dir && (d.Name() == "vendor" || d.Name() == "testdata" || fileExists(filepath.Join(p, "go.mod"))) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			b, _ := os.ReadFile(p)
			if reMainPkg.Match(b) {
				found = true
			}
		}
		return nil
	})
	return found
}

var reMainPkg = regexp.MustCompile(`(?m)^package main\b`)

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
