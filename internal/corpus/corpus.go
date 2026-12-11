// Package corpus measures the collectors against labelled repositories:
// each case is a directory tree with an expect.json naming the findings a
// correct tool reports (client, file, status). Precision gates releases;
// recall shows what is not yet recognised.
package corpus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"

	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

type Expected struct {
	Client string `json:"client"`
	File   string `json:"file"`
	Status string `json:"status"` // a status, or "action" for any status needing work
}

type CaseResult struct {
	Name           string
	TP, FP, FN     []string
	StatusMismatch []string
}

type Summary struct {
	Cases                   []CaseResult
	TP, FP, FN, StatusWrong int
}

func (s Summary) Precision() float64 {
	if s.TP+s.FP == 0 {
		return 1
	}
	return float64(s.TP) / float64(s.TP+s.FP)
}

func (s Summary) Recall() float64 {
	if s.TP+s.FN == 0 {
		return 1
	}
	return float64(s.TP) / float64(s.TP+s.FN)
}

// actionable is every status that puts work on the queue.
func actionable(status string) bool { return status != "compliant" }

// Evaluate scans every case under dir.
func Evaluate(dir string, in scanjob.Input) (Summary, error) {
	var sum Summary
	entries, err := os.ReadDir(dir)
	if err != nil {
		return sum, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		root := filepath.Join(dir, e.Name())
		var exp struct{ Findings []Expected }
		b, err := os.ReadFile(filepath.Join(root, "expect.json"))
		if err != nil {
			return sum, err
		}
		if err := json.Unmarshal(b, &exp); err != nil {
			return sum, err
		}
		res, err := scanjob.ScanDir(root, in)
		if err != nil {
			return sum, err
		}
		cr := CaseResult{Name: e.Name()}
		want := map[string]string{}
		for _, x := range exp.Findings {
			want[x.Client+" "+x.File] = x.Status
		}
		got := map[string]string{}
		for _, f := range res.Findings {
			if actionable(f.Status) {
				got[f.Client+" "+f.File] = f.Status
			}
		}
		for k, st := range got {
			w, ok := want[k]
			if !ok {
				cr.FP = append(cr.FP, k+" ("+st+")")
				continue
			}
			cr.TP = append(cr.TP, k)
			if w != "action" && w != st {
				cr.StatusMismatch = append(cr.StatusMismatch, k+": "+st+", labelled "+w)
			}
		}
		for k := range want {
			if _, ok := got[k]; !ok {
				cr.FN = append(cr.FN, k)
			}
		}
		sort.Strings(cr.FP)
		sort.Strings(cr.FN)
		sum.TP += len(cr.TP)
		sum.FP += len(cr.FP)
		sum.FN += len(cr.FN)
		sum.StatusWrong += len(cr.StatusMismatch)
		sum.Cases = append(sum.Cases, cr)
	}
	return sum, nil
}
