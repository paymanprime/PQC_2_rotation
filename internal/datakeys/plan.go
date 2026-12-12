package datakeys

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Step is one step of the move of a SOPS-managed secret set to
// post-quantum recipients. Who runs it matters: the product never holds a
// customer's decryption keys, so every step that decrypts runs in the
// customer's CI or on the customer-side runner.
type Step struct {
	Who, What, Gate string
}

// SOPSPlan is the order that actually removes the exposure. Re-wrapping the
// data key for new recipients (sops updatekeys) is not enough: the old
// wrapped copies stay in the repository's history, and they unwrap the same
// data key the current file still uses. The data key must change (sops
// rotate), and then every value it protected must change too, because old
// versions of the file are readable with the old data key.
func SOPSPlan() []Step {
	return []Step{
		{"customer", "Generate post-quantum identities (age-keygen -pq) in the place each recipient's key lives today", "every new recipient decodes as age1pq1 (ClassifyAge)"},
		{"product (pull request)", "Edit .sops.yaml: replace classical age and PGP recipients with the new ones; keep KMS", "SOPSConfig reports no finding; the CI check passes"},
		{"customer-side runner", "sops rotate -i on every file under the changed rules: a new data key, wrapped only for the new recipients", "SOPSFile reports no finding on any file"},
		{"customer", "Replace each secret value at its source (database password, API token) and write the new value with sops", "RotationCheck finds no value kept"},
		{"customer", "Remove the classical identities from every machine and CI secret store", "decryption with an old identity fails in a final runner job"},
	}
}

// RotationCheck runs where the plaintext is (the customer-side runner): it
// compares the decrypted values before and after step 4 and returns the
// names of values that did not change. Only names leave the customer.
func RotationCheck(before, after map[string]string) (kept []string) {
	for k, v := range before {
		if w, ok := after[k]; ok && w == v {
			kept = append(kept, k)
		}
	}
	sort.Strings(kept)
	return kept
}

// ReplaceRecipients is step 2 of SOPSPlan as an edit: in the creation rule
// that starts on line ruleLine of a .sops.yaml, the age recipients become
// the post-quantum ones the rule already lists plus those given, and the
// rule's PGP recipients go. KMS and other key services are kept. It edits
// lines, so comments and the rest of the file are untouched, and refuses
// what it cannot edit safely: key groups, anchors and flow lists.
func ReplaceRecipients(src string, ruleLine int, recipients []string) (string, error) {
	if len(recipients) == 0 {
		return "", errors.New("no recipients given")
	}
	keep := []string{}
	seen := map[string]bool{}
	add := func(r string) {
		if !seen[r] {
			seen[r] = true
			keep = append(keep, r)
		}
	}
	var given []string
	for _, r := range recipients {
		r = strings.TrimSpace(r)
		if k := ClassifyAge(r).Kind; k != "age-pq" {
			return "", fmt.Errorf("%s is not a post-quantum age recipient (%s); generate one with age-keygen -pq", short(r), k)
		}
		given = append(given, r)
	}
	if !regexp.MustCompile(`(?m)^\s*creation_rules:`).MatchString(src) {
		return "", errors.New("the file has no creation_rules list")
	}
	var rl *rule
	for _, r := range splitRules(src) {
		if r.line == ruleLine {
			rl = &r
			break
		}
	}
	if rl == nil {
		return "", fmt.Errorf("no creation rule starts on line %d", ruleLine)
	}
	if strings.Contains(rl.text, "key_groups") || strings.Contains(rl.text, "&") || strings.Contains(rl.text, "*") && regexp.MustCompile(`:\s*\*`).MatchString(rl.text) {
		return "", errors.New("the rule uses key groups or YAML anchors; edit it by hand")
	}
	// The post-quantum recipients the rule lists already come first.
	for _, m := range reAgeRecip.FindAllString(rl.text, -1) {
		if ClassifyAge(m).Kind == "age-pq" {
			add(m)
		}
	}
	for _, r := range given {
		add(r)
	}
	lines := strings.Split(src, "\n")
	start := ruleLine - 1
	end := start + strings.Count(strings.TrimSuffix(rl.text, "\n"), "\n") + 1
	// The rule's keys sit two columns right of its "- "; the first key is
	// read as if the dash were spaces, and the dash goes back on whichever
	// key comes first afterwards.
	dash := len(lines[start]) - len(strings.TrimLeft(lines[start], " "))
	keyInd := dash + 2
	in := append([]string{}, lines[start:end]...)
	in[0] = strings.Repeat(" ", keyInd) + strings.TrimPrefix(strings.TrimLeft(in[0], " "), "- ")
	var out []string
	at := -1 // where the age key goes
	for i := 0; i < len(in); {
		l := in[i]
		t := strings.TrimLeft(l, " ")
		key, val, colon := strings.Cut(t, ":")
		key = strings.TrimSpace(key)
		if !colon || len(l)-len(t) != keyInd || key != "age" && key != "pgp" {
			out = append(out, l)
			i++
			continue
		}
		if val = strings.TrimSpace(val); strings.HasPrefix(val, "[") || strings.HasPrefix(val, "{") {
			return "", fmt.Errorf("line %d: flow-style %s lists are edited by hand", start+i+1, key)
		}
		if key == "age" && at < 0 {
			at = len(out)
		}
		// The key's value runs on while lines are indented further.
		i++
		for i < len(in) {
			nt := strings.TrimLeft(in[i], " ")
			if nt != "" && len(in[i])-len(nt) <= keyInd {
				break
			}
			i++
		}
	}
	if at < 0 {
		// No age key yet: after the rule's last key line.
		at = len(out)
		for at > 0 && (strings.TrimSpace(out[at-1]) == "" || strings.HasPrefix(strings.TrimSpace(out[at-1]), "#")) {
			at--
		}
	}
	ageLine := strings.Repeat(" ", keyInd) + "age: " + strings.Join(keep, ",")
	out = append(out[:at], append([]string{ageLine}, out[at:]...)...)
	for k, l := range out {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			out[k] = strings.Repeat(" ", dash) + "- " + strings.TrimLeft(l, " ")
			break
		}
	}
	res := strings.Join(append(append(append([]string{}, lines[:start]...), out...), lines[end:]...), "\n")
	// The edit must have reached every classical recipient of the rule; one
	// left somewhere this edit does not look is for a person to move.
	for _, r := range splitRules(res) {
		if r.line != ruleLine {
			continue
		}
		for _, m := range reAgeRecip.FindAllString(r.text, -1) {
			if classical(ClassifyAge(m).Kind) {
				return "", errors.New("the rule lists a classical recipient where this edit cannot reach it; edit it by hand")
			}
		}
		if countPGP(r.text) > 0 {
			return "", errors.New("the rule lists PGP recipients where this edit cannot reach them; edit it by hand")
		}
	}
	return res, nil
}
