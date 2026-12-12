// Package civerify judges a change written by any tool, as a check in the
// customer's own CI (S5.4). It scans the tree before and after the change
// with the same collectors the product uses, matches findings by file and
// subject, and reports for each cryptographic setting the change touched
// whether it got stronger, weaker or stayed the same. It contains no model
// and calls no service: the verdict depends only on the two trees.
package civerify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

// Rank orders findings by what they leave exposed. 3: no post-quantum
// protection where it is available (or a legacy protocol); 2: post-quantum
// protection present but weakly configured, or a dated certificate finding;
// 0: nothing found.
func Rank(rule string) int {
	switch rule {
	case "tls.groups.explicit-no-hybrid", "tls.elb.policy-no-pq", "tls.elb.policy-legacy", "ssh.kex.explicit-no-pq",
		"go.tls.curves-no-hybrid", "go.mod.tlsmlkem-default-off", "go.godebug.tlsmlkem-off", "go.env.tlsmlkem-off",
		"gcp.sslpolicy.pq-deferred", "gcp.sslpolicy.legacy-tls",
		// Stage 6: a change that adds classical public-key encryption, or
		// commits a ciphertext made with it, fails the check.
		"data.sops.pq-undermined", "data.sops.classical-recipients", "data.sops.file-classical", "data.sops.invalid-recipient",
		"data.age.file-classical", "data.age.classical-recipient", "data.age.invalid-recipient",
		"data.kms.rsa-encryption", "data.kms.ecdh", "data.kms.gcp-asymmetric-decrypt":
		return 3
	case "":
		return 0
	}
	return 2
}

// Outcome of one setting.
type Outcome string

const (
	Improved   Outcome = "improved"
	Regressed  Outcome = "regressed"
	Introduced Outcome = "introduced"
	Unchanged  Outcome = "unchanged" // the file changed, the setting did not get better or worse
	Broken     Outcome = "broken"    // the file no longer parses
)

// Item is one setting's before and after.
type Item struct {
	File    string           `json:"file"`
	Subject string           `json:"subject"`
	Line    int              `json:"line"`
	Outcome Outcome          `json:"outcome"`
	Before  *scanjob.Finding `json:"before,omitempty"`
	After   *scanjob.Finding `json:"after,omitempty"`
	Detail  string           `json:"detail"`
}

// Verdict for the whole change.
type Verdict string

const (
	Pass    Verdict = "pass"    // something got stronger and nothing got weaker
	Neutral Verdict = "neutral" // no cryptographic setting changed for better or worse
	Warn    Verdict = "warn"    // a weakly configured setting was introduced
	Fail    Verdict = "fail"    // a setting got weaker, lost post-quantum protection, or stopped parsing
)

type Report struct {
	Verdict      Verdict  `json:"verdict"`
	ChangedFiles []string `json:"changed_files"`
	Items        []Item   `json:"items"`
	Problems     []string `json:"problems,omitempty"` // collector problems in the head tree
}

func key(f scanjob.Finding) string { return f.File + "\x00" + f.Subject }

// Fingerprint is stable across runs for the same setting and rule, so
// code-scanning tools do not open duplicate alerts.
func Fingerprint(file, subject, rule string) string {
	h := sha256.Sum256([]byte("autopilot/v1\x00" + file + "\x00" + subject + "\x00" + rule))
	return hex.EncodeToString(h[:16])
}

// Changed lists files whose contents differ between the trees (added,
// removed or edited), skipping .git.
func Changed(base, head string) ([]string, error) {
	sums := func(root string) (map[string][32]byte, error) {
		m := map[string][32]byte{}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			m[filepath.ToSlash(rel)] = sha256.Sum256(b)
			return nil
		})
		return m, err
	}
	a, err := sums(base)
	if err != nil {
		return nil, err
	}
	b, err := sums(head)
	if err != nil {
		return nil, err
	}
	var out []string
	for p, s := range b {
		if t, ok := a[p]; !ok || !bytes.Equal(s[:], t[:]) {
			out = append(out, p)
		}
	}
	for p := range a {
		if _, ok := b[p]; !ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

func open(fs []scanjob.Finding) map[string]scanjob.Finding {
	m := map[string]scanjob.Finding{}
	for _, f := range fs {
		if f.Status == "compliant" || f.Status == "done" {
			continue
		}
		k := key(f)
		if g, ok := m[k]; !ok || Rank(f.Rule) > Rank(g.Rule) {
			m[k] = f
		}
	}
	return m
}

// problemsByFile maps each collector problem to the file it names
// ("path: message").
func problemsByFile(ps []string) map[string]string {
	m := map[string]string{}
	for _, p := range ps {
		if i := strings.Index(p, ": "); i > 0 {
			m[p[:i]] = p[i+2:]
		}
	}
	return m
}

// Judge compares the two trees.
func Judge(base, head string, in scanjob.Input) (Report, error) {
	var r Report
	changed, err := Changed(base, head)
	if err != nil {
		return r, err
	}
	r.ChangedFiles = changed
	if len(changed) == 0 {
		r.Verdict = Neutral
		return r, nil
	}
	before, err := scanjob.ScanDir(base, in)
	if err != nil {
		return r, err
	}
	after, err := scanjob.ScanDir(head, in)
	if err != nil {
		return r, err
	}
	r.Problems = after.Problems
	isChanged := map[string]bool{}
	for _, c := range changed {
		isChanged[c] = true
	}
	b, a := open(before.Findings), open(after.Findings)
	keys := map[string]bool{}
	for k := range b {
		keys[k] = true
	}
	for k := range a {
		keys[k] = true
	}
	for k := range keys {
		fb, inB := b[k]
		fa, inA := a[k]
		file := strings.SplitN(k, "\x00", 2)[0]
		if !isChanged[file] {
			continue // a setting in a file the change did not touch
		}
		it := Item{File: file, Subject: strings.SplitN(k, "\x00", 2)[1]}
		if inB {
			it.Before, it.Line = &fb, fb.Line
		}
		if inA {
			it.After, it.Line = &fa, fa.Line
		}
		rb, ra := 0, 0
		if inB {
			rb = Rank(fb.Rule)
		}
		if inA {
			ra = Rank(fa.Rule)
		}
		switch {
		case !inB && inA:
			it.Outcome, it.Detail = Introduced, fa.Reason
		case ra < rb:
			it.Outcome = Improved
			if inA {
				it.Detail = "now " + fa.Rule + ": " + fa.Reason
			} else {
				it.Detail = "resolved: " + fb.Rule
			}
		case ra > rb:
			it.Outcome, it.Detail = Regressed, "was "+fb.Rule+", now "+fa.Rule+": "+fa.Reason
		default:
			it.Outcome = Unchanged
			if inA && fa.Current != fb.Current {
				it.Detail = "value changed (" + fb.Current + " to " + fa.Current + ") but the finding remains: " + fa.Rule
			} else {
				it.Detail = "still " + fa.Rule
			}
		}
		r.Items = append(r.Items, it)
	}
	// A changed file that parsed before and does not now is a failure: the
	// service that loads it will not start.
	// A setting in such a file cannot be judged: the collector found nothing
	// because it read nothing, which would otherwise look like a fix.
	pb, pa := problemsByFile(before.Problems), problemsByFile(after.Problems)
	broken := map[string]bool{}
	for _, c := range changed {
		if msg, ok := pa[c]; ok {
			if _, was := pb[c]; !was {
				broken[c] = true
				r.Items = append(r.Items, Item{File: c, Subject: "(file)", Outcome: Broken, Detail: "no longer parses: " + msg})
			}
		}
	}
	kept := r.Items[:0]
	for _, it := range r.Items {
		if broken[it.File] && it.Outcome != Broken {
			continue
		}
		kept = append(kept, it)
	}
	r.Items = kept
	sort.Slice(r.Items, func(i, j int) bool {
		if r.Items[i].File != r.Items[j].File {
			return r.Items[i].File < r.Items[j].File
		}
		return r.Items[i].Subject < r.Items[j].Subject
	})
	r.Verdict = Neutral
	for _, it := range r.Items {
		switch {
		case it.Outcome == Broken || it.Outcome == Regressed || (it.Outcome == Introduced && Rank(it.After.Rule) >= 3):
			r.Verdict = Fail
		case it.Outcome == Introduced && r.Verdict != Fail:
			r.Verdict = Warn
		case it.Outcome == Improved && r.Verdict == Neutral:
			r.Verdict = Pass
		}
	}
	return r, nil
}

// ExitCode is what the CI step returns: 1 fails the job.
func (r Report) ExitCode(failOnWarn bool) int {
	if r.Verdict == Fail || (failOnWarn && r.Verdict == Warn) {
		return 1
	}
	return 0
}
