package civerify

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// SARIF writes a SARIF 2.1.0 log with one result per item that leaves a
// setting exposed (introduced, regressed, broken, or touched and still
// open). Improvements are not results: code scanning would show them as
// alerts. Each rule is a finding rule; fingerprints make results stable.
func (r Report) SARIF(toolVersion string) ([]byte, error) {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string `json:"id"`
		Name             string `json:"name,omitempty"`
		ShortDescription msg    `json:"shortDescription"`
		HelpURI          string `json:"helpUri,omitempty"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type artifact struct {
		URI string `json:"uri"`
	}
	type phys struct {
		ArtifactLocation artifact `json:"artifactLocation"`
		Region           *region  `json:"region,omitempty"`
	}
	type loc struct {
		PhysicalLocation phys `json:"physicalLocation"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             msg               `json:"message"`
		Locations           []loc             `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          map[string]string `json:"properties,omitempty"`
	}
	rules := map[string]rule{}
	var results []result
	for _, it := range r.Items {
		var f = it.After
		if f == nil {
			f = it.Before
		}
		ruleID := "file.parse"
		if it.Outcome != Broken && f != nil {
			ruleID = f.Rule
		}
		level := "warning"
		switch it.Outcome {
		case Improved:
			continue
		case Broken, Regressed:
			level = "error"
		case Introduced:
			if Rank(ruleID) >= 3 {
				level = "error"
			}
		case Unchanged:
			level = "note"
		}
		if _, ok := rules[ruleID]; !ok {
			desc := "A changed configuration file no longer parses"
			if ruleID != "file.parse" {
				desc = strings.ReplaceAll(ruleID, ".", " ")
			}
			rules[ruleID] = rule{ID: ruleID, ShortDescription: msg{desc}}
		}
		res := result{RuleID: ruleID, Level: level, Message: msg{string(it.Outcome) + ": " + it.Subject + ": " + it.Detail},
			Locations:           []loc{{PhysicalLocation: phys{ArtifactLocation: artifact{URI: it.File}}}},
			PartialFingerprints: map[string]string{"autopilotSetting/v1": Fingerprint(it.File, it.Subject, ruleID)},
			Properties:          map[string]string{"outcome": string(it.Outcome)}}
		if it.Line > 0 {
			res.Locations[0].PhysicalLocation.Region = &region{StartLine: it.Line}
		}
		results = append(results, res)
	}
	var rl []rule
	for _, x := range rules {
		rl = append(rl, x)
	}
	sort.Slice(rl, func(i, j int) bool { return rl[i].ID < rl[j].ID })
	if results == nil {
		results = []result{}
	}
	if rl == nil {
		rl = []rule{}
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "autopilot-verify", "semanticVersion": toolVersion, "informationUri": "https://github.com/paymanprime/rotation_pqc/verify", "rules": rl,
			}},
			"results": results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}

// CodeQuality writes GitLab's Code Quality report (a subset of the
// CodeClimate format), which the merge request widget shows on every tier.
func (r Report) CodeQuality() ([]byte, error) {
	type lines struct {
		Begin int `json:"begin"`
	}
	type location struct {
		Path  string `json:"path"`
		Lines lines  `json:"lines"`
	}
	type issue struct {
		Description string   `json:"description"`
		CheckName   string   `json:"check_name"`
		Fingerprint string   `json:"fingerprint"`
		Severity    string   `json:"severity"`
		Location    location `json:"location"`
	}
	out := []issue{}
	for _, it := range r.Items {
		f := it.After
		if f == nil {
			f = it.Before
		}
		rule := "file.parse"
		if it.Outcome != Broken && f != nil {
			rule = f.Rule
		}
		sev := ""
		switch it.Outcome {
		case Broken, Regressed:
			sev = "critical"
		case Introduced:
			sev = "minor"
			if Rank(rule) >= 3 {
				sev = "critical"
			}
		case Unchanged:
			sev = "info"
		default:
			continue
		}
		line := it.Line
		if line < 1 {
			line = 1
		}
		out = append(out, issue{Description: string(it.Outcome) + ": " + it.Subject + ": " + it.Detail, CheckName: rule,
			Fingerprint: Fingerprint(it.File, it.Subject, rule), Severity: sev, Location: location{it.File, lines{line}}})
	}
	return json.MarshalIndent(out, "", "  ")
}

// Markdown is the summary for a pull or merge request comment or a job log.
func (r Report) Markdown() string {
	var b strings.Builder
	icon := map[Verdict]string{Pass: "PASS", Neutral: "NEUTRAL", Warn: "WARN", Fail: "FAIL"}[r.Verdict]
	fmt.Fprintf(&b, "### Rotation Autopilot verification: %s\n\n", icon)
	if len(r.Items) == 0 {
		fmt.Fprintf(&b, "%d files changed; no cryptographic setting in them got stronger or weaker.\n", len(r.ChangedFiles))
		return b.String()
	}
	b.WriteString("| Outcome | File | Setting | Detail |\n|---|---|---|---|\n")
	for _, it := range r.Items {
		d := strings.ReplaceAll(it.Detail, "|", "\\|")
		fmt.Fprintf(&b, "| %s | `%s`:%d | %s | %s |\n", it.Outcome, it.File, it.Line, it.Subject, d)
	}
	return b.String()
}
