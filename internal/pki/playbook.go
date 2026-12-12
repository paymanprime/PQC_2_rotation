package pki

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/yamlite"
)

// The playbook (S4.2) moves a PKI to a new root or issuer in five steps:
//
//  1. Create the new CA with the customer's own CA software or key store.
//  2. Distribute a bundle with both anchors through every channel.
//  3. Prove acceptance: each relying party accepts a certificate from the
//     new hierarchy, through the running process.
//  4. Switch issuance to the new hierarchy.
//  5. Remove the old anchor once every certificate the old hierarchy
//     issued has expired.
//
// Why no valid certificate is rejected. Let t_s be the time issuance
// starts to switch, W the time the switch takes across issuers, L the
// longest lifetime the old hierarchy issues and S the clock skew relying
// parties tolerate. (a) A certificate from the new hierarchy is first
// presented at or after t_s. Step 4 starts only after step 3 showed every
// relying party's running process accepting the new anchor, and the new
// anchor stays in every bundle, so the certificate is accepted. (b) A
// certificate from the old hierarchy is issued no later than t_s + W and
// accepted until at most t_s + W + L + S. The old anchor is removed no
// earlier than that, so it is still trusted while any such certificate is
// valid. Step 3 counts only acceptance through the running process,
// because many TLS stacks read the trust store once, at start: a file
// that has changed on disk proves nothing about a process that read it
// before the change (TestPlaybookOnGoTLS shows this).

type Step int

const (
	Create Step = iota + 1
	Distribute
	Prove
	Switch
	Retire
	Done
)

func (s Step) String() string {
	return [...]string{"", "create", "distribute", "prove", "switch", "retire", "done"}[s]
}

// Acceptance is one relying party's result against a test certificate
// from the new hierarchy.
type Acceptance struct {
	At      time.Time `json:"at"`
	Through string    `json:"through"` // running-process, fresh-process, lab
	OK      bool      `json:"ok"`
	Detail  string    `json:"detail,omitempty"`
}

type Plan struct {
	Old         string                `json:"old"` // SHA-256 of the old anchor
	New         string                `json:"new"` // and of the new one, once created
	Decision    Decision              `json:"decision"`
	Channels    []string              `json:"channels"`
	Workloads   []string              `json:"workloads"`
	MaxLife     time.Duration         `json:"max_life"`    // L
	SwitchSpan  time.Duration         `json:"switch_span"` // W
	Skew        time.Duration         `json:"skew"`        // S
	Step        Step                  `json:"step"`
	Distributed map[string]time.Time  `json:"distributed"`
	Accepted    map[string]Acceptance `json:"accepted"`
	SwitchedAt  time.Time             `json:"switched_at"`
	Log         []string              `json:"log"`
}

func NewPlan(old string, d Decision, channels, workloads []string, maxLife, span, skew time.Duration) *Plan {
	return &Plan{Old: old, Decision: d, Channels: channels, Workloads: workloads, MaxLife: maxLife, SwitchSpan: span, Skew: skew,
		Step: Create, Distributed: map[string]time.Time{}, Accepted: map[string]Acceptance{}}
}

// RetireAfter is the earliest time the old anchor may go.
func (p *Plan) RetireAfter() time.Time {
	return p.SwitchedAt.Add(p.SwitchSpan + p.MaxLife + p.Skew)
}

// GateError lists what a step still waits for.
type GateError struct {
	Step    Step
	Missing []string
}

func (e *GateError) Error() string {
	return fmt.Sprintf("cannot leave step %d (%s): %s", e.Step, e.Step, strings.Join(e.Missing, "; "))
}

// Advance moves to the next step if its gate is satisfied at time now.
func (p *Plan) Advance(now time.Time) error {
	var missing []string
	switch p.Step {
	case Create:
		if p.New == "" {
			missing = append(missing, "the new CA's certificate is not recorded")
		}
	case Distribute:
		for _, c := range p.Channels {
			if _, ok := p.Distributed[c]; !ok {
				missing = append(missing, "channel "+c+" not yet observed carrying both anchors")
			}
		}
	case Prove:
		var last time.Time
		for _, t := range p.Distributed {
			if t.After(last) {
				last = t
			}
		}
		for _, w := range p.Workloads {
			a, ok := p.Accepted[w]
			switch {
			case !ok:
				missing = append(missing, w+": no acceptance test")
			case !a.OK:
				missing = append(missing, w+": refused the new hierarchy ("+a.Detail+")")
			case a.Through != "running-process":
				missing = append(missing, w+": accepted only in a "+a.Through+"; the running process may still hold the old trust store")
			case a.At.Before(last):
				missing = append(missing, w+": tested before the last distribution")
			}
		}
	case Switch:
		if p.SwitchedAt.IsZero() {
			missing = append(missing, "issuance not yet switched")
		} else if now.Before(p.RetireAfter()) {
			missing = append(missing, fmt.Sprintf("old-hierarchy certificates may be valid until %s", p.RetireAfter().UTC().Format(time.RFC3339)))
		}
	case Retire, Done:
		p.Step = Done
		return nil
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return &GateError{p.Step, missing}
	}
	p.Log = append(p.Log, fmt.Sprintf("%s: %s -> %s", now.UTC().Format(time.RFC3339), p.Step, p.Step+1))
	p.Step++
	return nil
}

// RecordSwitch notes when issuance began to switch (step 4).
func (p *Plan) RecordSwitch(t time.Time) error {
	if p.Step != Switch {
		return fmt.Errorf("issuance may switch only in step 4; the plan is in step %d (%s)", p.Step, p.Step)
	}
	p.SwitchedAt = t
	return nil
}

// Rollback says how to undo the current step. Every step before 5 can be
// undone without rejecting a valid certificate.
func (p *Plan) Rollback() string {
	switch p.Step {
	case Create, Distribute, Prove:
		return "remove the new anchor from the channels; nothing was issued from it"
	case Switch:
		return "switch issuance back; both anchors are still distributed, so certificates from either hierarchy stay valid"
	case Retire:
		return "re-add the old anchor through the same channels"
	}
	return "nothing to undo"
}

// --- the changes each step writes -----------------------------------

// Fingerprint is the SHA-256 of a PEM certificate's DER.
func Fingerprint(certPEM []byte) (string, error) {
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return "", fmt.Errorf("no PEM certificate")
	}
	h := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(h[:]), nil
}

func blocks(b []byte) [][]byte {
	var out [][]byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		if blk.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes}))
		}
	}
}

// MergeBundle returns bundle with the certificates of add appended,
// skipping any already present. Existing certificates keep their order.
func MergeBundle(bundle, add []byte) []byte {
	seen := map[string]bool{}
	var out bytes.Buffer
	for _, c := range append(blocks(bundle), blocks(add)...) {
		f, _ := Fingerprint(c)
		if !seen[f] {
			seen[f] = true
			out.Write(c)
		}
	}
	return out.Bytes()
}

// RemoveFromBundle drops the certificate with the given fingerprint and
// refuses to leave the bundle empty.
func RemoveFromBundle(bundle []byte, sha string) ([]byte, error) {
	var out bytes.Buffer
	kept := 0
	for _, c := range blocks(bundle) {
		if f, _ := Fingerprint(c); f == sha {
			continue
		}
		out.Write(c)
		kept++
	}
	if kept == 0 {
		return nil, fmt.Errorf("refusing to remove the last anchor")
	}
	return out.Bytes(), nil
}

func indent(pemText []byte, n int) string {
	pad := strings.Repeat(" ", n)
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(string(pemText), "\n"), "\n") {
		b.WriteString(pad + l + "\n")
	}
	return b.String()
}

// AddToClusterTrustBundle appends a certificate to spec.trustBundle.
func AddToClusterTrustBundle(src string, certPEM []byte) (string, error) {
	lines := strings.SplitAfter(src, "\n")
	start, ind := -1, 0
	for i, l := range lines {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "trustBundle:") && strings.HasSuffix(t, "|") {
			start = i
			ind = len(l) - len(strings.TrimLeft(l, " ")) + 2
		}
	}
	if start < 0 {
		return "", fmt.Errorf("no block-scalar trustBundle")
	}
	end := start + 1
	for end < len(lines) {
		l := lines[end]
		if strings.TrimSpace(l) != "" && len(l)-len(strings.TrimLeft(l, " ")) < ind {
			break
		}
		end++
	}
	if !strings.HasSuffix(lines[end-1], "\n") {
		lines[end-1] += "\n"
	}
	out := append(append(append([]string{}, lines[:end]...), indent(certPEM, ind)), lines[end:]...)
	return strings.Join(out, ""), nil
}

// AddBundleSource adds an inLine source with the certificate to a
// trust-manager Bundle.
func AddBundleSource(src string, certPEM []byte) (string, error) {
	docs := yamlite.Parse(src)
	for _, d := range docs {
		if d.Str("kind") != "Bundle" {
			continue
		}
		srcs := d.Get("spec", "sources")
		if srcs == nil || len(srcs.Items()) == 0 {
			return "", fmt.Errorf("Bundle has no sources list")
		}
		items := srcs.Items()
		lastItem := items[len(items)-1]
		lines := strings.SplitAfter(src, "\n")
		// The list ends at the first line after the last item that is
		// indented no deeper than the item's dash.
		end := lastItem.Line
		for end < len(lines) {
			l := lines[end]
			if strings.TrimSpace(l) != "" && len(l)-len(strings.TrimLeft(l, " ")) <= lastItem.Indent {
				break
			}
			end++
		}
		dash := strings.Repeat(" ", lastItem.Indent)
		entry := dash + "- inLine: |\n" + indent(certPEM, lastItem.Indent+4)
		out := append(append(append([]string{}, lines[:end]...), entry), lines[end:]...)
		return strings.Join(out, ""), nil
	}
	return "", fmt.Errorf("no Bundle")
}

// SwitchCertManagerIssuer points a Certificate's issuerRef at the new
// issuer: the step 4 change for cert-manager.
func SwitchCertManagerIssuer(src, certificate, newIssuer string) (string, error) {
	for _, d := range yamlite.Parse(src) {
		if d.Str("kind") != "Certificate" || d.Str("metadata", "name") != certificate {
			continue
		}
		n := d.Get("spec", "issuerRef", "name")
		if n == nil {
			return "", fmt.Errorf("Certificate %s has no issuerRef.name", certificate)
		}
		lines := strings.SplitAfter(src, "\n")
		l := lines[n.Line-1]
		lines[n.Line-1] = strings.Replace(l, n.Value, newIssuer, 1)
		return strings.Join(lines, ""), nil
	}
	return "", fmt.Errorf("no Certificate %s", certificate)
}

// AnchorsIn lists the SHA-256 of every CA certificate in any text: a PEM
// file, or PEM indented inside YAML.
func AnchorsIn(src string) []string { return anchors(&Graph{}, "", src) }

// RemoveFromText removes the certificate with the given fingerprint from
// any text, PEM inside YAML included, line by line: the step 5 change for
// a ClusterTrustBundle. It refuses to leave the text without an anchor.
func RemoveFromText(src, sha string) (string, error) {
	cut := -1
	var end int
	for _, m := range rePEM.FindAllStringSubmatchIndex(src, -1) {
		body := strings.Join(strings.Fields(src[m[4]:m[5]]), "")
		blk, _ := pem.Decode([]byte("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n"))
		if blk == nil {
			continue
		}
		h := sha256.Sum256(blk.Bytes)
		if hex.EncodeToString(h[:]) == sha {
			cut, end = m[0], m[1]
			break
		}
	}
	if cut < 0 {
		return "", fmt.Errorf("the anchor is not in the file")
	}
	// Whole lines: from the BEGIN line's start to the END line's newline.
	if end < len(src) && src[end] == '\n' {
		end++
	}
	out := src[:cut] + src[end:]
	if len(AnchorsIn(out)) == 0 {
		return "", fmt.Errorf("refusing to remove the last anchor")
	}
	return out, nil
}
