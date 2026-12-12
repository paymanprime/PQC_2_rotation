// Command plannereval measures the planner's first-attempt pass rate on the
// evaluation suite, one provider at a time: the number M8 asks for, by
// provider and prompt version. It runs where the keys are (the providers
// are named as for the worker) and writes one JSON report per provider.
//
//	MODEL_PROVIDER_A=anthropic:MODEL MODEL_PROVIDER_A_KEY=... \
//	MODEL_PROVIDER_B=openai:MODEL MODEL_PROVIDER_B_KEY=... \
//	go run ./cmd/plannereval -cases internal/corpus/testdata/cases
//
// The files of the suite are sent to the providers, redacted. Use only
// cases that may leave the building.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/planner"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

type report struct {
	Provider string            `json:"provider"`
	Spec     string            `json:"spec"`
	Prompt   string            `json:"prompt"`
	At       time.Time         `json:"at"`
	Report   planner.Report    `json:"report"`
	Outcomes []planner.Outcome `json:"outcomes"`
	Calls    []planner.Call    `json:"calls"`
}

func main() {
	cases := flag.String("cases", "internal/corpus/testdata/cases", "directory of case repositories, one per subdirectory")
	out := flag.String("out", "", "write the reports here as JSON (default: standard output)")
	flag.Parse()
	dirs, _ := filepath.Glob(filepath.Join(*cases, "*"))
	sort.Strings(dirs)
	in := scanjob.Input{Now: time.Now(), Margin: 7 * 24 * time.Hour}
	tasks, err := planner.SuiteTasks(dirs, in)
	if err != nil || len(tasks) == 0 {
		fmt.Fprintln(os.Stderr, "no tasks:", err)
		os.Exit(2)
	}
	hc := &http.Client{Timeout: 90 * time.Second}
	var reports []report
	for _, m := range []struct{ label, spec, key string }{
		{"provider-a", os.Getenv("MODEL_PROVIDER_A"), os.Getenv("MODEL_PROVIDER_A_KEY")},
		{"provider-b", os.Getenv("MODEL_PROVIDER_B"), os.Getenv("MODEL_PROVIDER_B_KEY")},
	} {
		if m.spec == "" {
			continue
		}
		pr, err := planner.ParseProvider(m.label, m.spec, m.key, hc)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		// One provider per gateway: a refusal is the provider's, not a
		// reason to ask the other.
		p := &planner.Planner{G: &planner.Gateway{Providers: []planner.Provider{pr}}, Input: in}
		rep, outs := planner.Evaluate(context.Background(), p, tasks)
		reports = append(reports, report{Provider: m.label, Spec: m.spec, Prompt: planner.PlanPrompt.Version(), At: time.Now().UTC(),
			Report: rep, Outcomes: outs, Calls: p.G.Calls})
		fmt.Fprintf(os.Stderr, "%s (%s): %d tasks, first-attempt pass %d (%.2f), declined %d, failures by check %v\n",
			m.label, m.spec, rep.Tasks, rep.FirstPass, rep.Rate, rep.Declined, rep.ByCheck)
	}
	if len(reports) == 0 {
		fmt.Fprintln(os.Stderr, "name a provider: MODEL_PROVIDER_A=anthropic:MODEL and MODEL_PROVIDER_A_KEY, or _B")
		os.Exit(2)
	}
	w := os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer f.Close()
		w = f
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(reports)
}
