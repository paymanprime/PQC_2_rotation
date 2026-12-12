package planner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

// The planner's prompt. Version 1.
var PlanPrompt = Prompt{
	ID: "plan-change",
	System: "You change configuration and code so that a cryptographic finding is fixed. " +
		"Reply with one unified diff and nothing else. Change only the file named in the finding. " +
		"Do not add comments, reformat, or change anything unrelated. If you cannot fix it safely, reply REFUSE.",
	User: "Finding:\n{{finding}}\n\nFile {{path}}:\n{{content}}\n",
}

// Task is one finding the planner is asked to fix. Either Root names the
// repository on disk (the evaluation suite), or Content, Before and Rescan
// stand in for it (the worker, which never unpacks an archive: the scan
// sandbox returns the file and scans the changed tree).
type Task struct {
	ID      string
	Root    string // repository on disk
	Finding scanjob.Finding

	Content string            // the finding's file
	Before  []scanjob.Finding // what the scan that produced the finding reported
	Rescan  func(ctx context.Context, path, content string) (scanjob.Result, error)
}

// Outcome is the planner's attempt and the checks on it.
type Outcome struct {
	Task     string          `json:"task"`
	Provider string          `json:"provider,omitempty"`
	Diff     string          `json:"diff,omitempty"`
	Checks   []verify.Result `json:"checks"`
	Pass     bool            `json:"pass"`
	Note     string          `json:"note"` // for the pull request
}

// MaxChangedLines bounds an agent's diff: the long tail is small edits.
const MaxChangedLines = 12

type Planner struct {
	G     *Gateway
	Input scanjob.Input
}

func findingKey(f scanjob.Finding) string { return f.Rule + "|" + f.File + "|" + f.Subject }

// Plan asks for a diff and checks it: (1) scope: only the finding's file,
// at most MaxChangedLines lines; (2) the diff applies exactly; (3) a
// re-scan of the changed tree no longer reports the finding and reports
// nothing new. Only a change that passes all three is offered, labelled as
// written by an agent.
func (p *Planner) Plan(ctx context.Context, t Task) Outcome {
	o := Outcome{Task: t.ID}
	content := []byte(t.Content)
	if t.Rescan == nil {
		var err error
		if content, err = os.ReadFile(filepath.Join(t.Root, t.Finding.File)); err != nil {
			o.Note = err.Error()
			return o
		}
	}
	fj, _ := json.MarshalIndent(t.Finding, "", "  ")
	answer, provider, err := p.G.Ask(ctx, PlanPrompt, map[string]string{"finding": string(fj), "path": t.Finding.File, "content": string(content)}, 2000)
	o.Provider = provider
	if err != nil {
		o.Note = err.Error()
		return o
	}
	o.Diff = ExtractDiff(answer)
	scope := verify.Result{Property: "S agent diff within scope"}
	after, err := Apply(map[string]string{t.Finding.File: string(content)}, o.Diff)
	switch {
	case err != nil:
		scope.Detail = err.Error()
	case len(after) != 1 || after[t.Finding.File] == "":
		scope.Detail = "the diff touches other files"
	default:
		rm, add := verify.Changed(string(content), after[t.Finding.File])
		if rm+add > MaxChangedLines {
			scope.Detail = fmt.Sprintf("%d lines changed, limit %d", rm+add, MaxChangedLines)
		} else {
			scope.Pass, scope.Detail = true, fmt.Sprintf("1 file, %d lines removed, %d added", rm, add)
		}
	}
	o.Checks = append(o.Checks, scope)
	if !scope.Pass {
		return o
	}
	rescan := verify.Result{Property: "R re-scan clears the finding, adds none"}
	if t.Rescan == nil {
		t.Before, t.Rescan = p.local(t.Root)
	}
	{
		res, err := t.Rescan(ctx, t.Finding.File, after[t.Finding.File])
		was := map[string]bool{}
		for _, f := range t.Before {
			was[findingKey(f)] = true
		}
		var still, added []string
		for _, f := range res.Findings {
			switch {
			case f.Status == "done" || f.Status == "compliant": // the collector reports what it now sees
			case findingKey(f) == findingKey(t.Finding):
				still = append(still, f.Status)
			case !was[findingKey(f)]:
				added = append(added, f.Rule+" "+f.File)
			}
		}
		switch {
		case err != nil:
			rescan.Detail = err.Error()
		case len(still) > 0:
			rescan.Detail = "finding still reported (" + strings.Join(still, ",") + ")"
		case len(added) > 0:
			rescan.Detail = "new findings: " + strings.Join(added, "; ")
		default:
			rescan.Pass, rescan.Detail = true, "finding cleared, nothing new"
		}
	}
	o.Checks = append(o.Checks, rescan)
	o.Pass = rescan.Pass
	if o.Pass {
		o.Note = fmt.Sprintf("Written by an agent (%s, prompt %s) and checked by the scope rule and a re-scan. Review it as you would a colleague's change.",
			provider, PlanPrompt.Version())
	}
	return o
}

// local scans a repository on disk, and re-scans a copy with one file
// replaced.
func (p *Planner) local(root string) ([]scanjob.Finding, func(context.Context, string, string) (scanjob.Result, error)) {
	before, _ := scanjob.ScanDir(root, p.Input)
	return before.Findings, func(_ context.Context, path, content string) (scanjob.Result, error) {
		tmp, err := os.MkdirTemp("", "planner-")
		if err != nil {
			return scanjob.Result{}, err
		}
		defer os.RemoveAll(tmp)
		if err := copyTree(root, tmp); err != nil {
			return scanjob.Result{}, err
		}
		if err := os.WriteFile(filepath.Join(tmp, path), []byte(content), 0o644); err != nil {
			return scanjob.Result{}, err
		}
		return scanjob.ScanDir(tmp, p.Input)
	}
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
}

// Report is the evaluation suite's result for one configuration.
type Report struct {
	Tasks      int            `json:"tasks"`
	FirstPass  int            `json:"first_attempt_pass"`
	Rate       float64        `json:"first_attempt_pass_rate"`
	ByCheck    map[string]int `json:"failures_by_check"`
	Declined   int            `json:"declined"`
	Calls      int            `json:"calls"`
	Redactions int            `json:"redactions"`
}

// Evaluate runs the planner over a suite once each (first attempt only)
// and reports the verifier pass rate, the number the build plan asks M8 to
// report.
func Evaluate(ctx context.Context, p *Planner, tasks []Task) (Report, []Outcome) {
	r := Report{Tasks: len(tasks), ByCheck: map[string]int{}}
	var outs []Outcome
	for _, t := range tasks {
		o := p.Plan(ctx, t)
		outs = append(outs, o)
		switch {
		case o.Pass:
			r.FirstPass++
		case len(o.Checks) == 0:
			r.Declined++
		default:
			r.ByCheck[o.Checks[len(o.Checks)-1].Property]++
		}
	}
	r.Calls = len(p.G.Calls)
	for _, c := range p.G.Calls {
		r.Redactions += c.Redactions
	}
	if r.Tasks > 0 {
		r.Rate = float64(r.FirstPass) / float64(r.Tasks)
	}
	return r, outs
}

// SuiteTasks builds the evaluation suite from repositories on disk: every
// finding that is a change to a file and not a certificate (certificates
// have templates for every client the collectors know). The Stage 1
// accuracy corpus gives the first ten; design partners' long tail adds
// more cases as directories.
func SuiteTasks(dirs []string, in scanjob.Input) ([]Task, error) {
	var tasks []Task
	for _, d := range dirs {
		res, err := scanjob.ScanDir(d, in)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d, err)
		}
		for _, f := range res.Findings {
			if f.File != "" && (f.Status == "change" || f.Status == "assisted") && f.Surface != "cert" && f.Surface != "pki" {
				tasks = append(tasks, Task{ID: filepath.Base(d) + ":" + f.Rule, Root: d, Finding: f})
			}
		}
	}
	return tasks, nil
}
