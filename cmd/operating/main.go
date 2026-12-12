// Command operating runs the SOC 2 Type II operating tests (S5.10) over an
// exported population: every occurrence of every control in the period,
// tested, with the deterministic sample the auditor will draw beside it.
// It is run weekly through the observation period, so an exception is
// found and handled when it happens rather than in fieldwork.
//
//	go run ./cmd/operating -from 2027-07-01 -to 2028-01-01 -seed <auditor's seed> population.json
//
// population.json is controls.Population as JSON: merged pull requests
// with their approvals, production deploys with their approvers, periodic
// records (access reviews, restore tests), vulnerabilities, days with a
// signed evidence head, joiners and leavers, and from Stage 6 the support
// sessions in the company's access logs with the support.access events in
// the tenants' audit logs (SUP-1). The exports that fill it
// come from GitHub, the evidence chain and the HR record; they are not
// built yet (Stage 5 report, Section 15). It writes a Markdown report to
// standard output and exits 1 if any control has an exception.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/controls"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("operating", flag.ContinueOnError)
	fs.SetOutput(errw)
	from := fs.String("from", "", "first day of the period (YYYY-MM-DD)")
	to := fs.String("to", "", "day after the period (YYYY-MM-DD)")
	seed := fs.String("seed", "", "the sampling seed (the auditor's)")
	asJSON := fs.Bool("json", false, "write the outcomes as JSON instead of Markdown")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *seed == "" {
		fmt.Fprintln(errw, "usage: operating -from YYYY-MM-DD -to YYYY-MM-DD -seed SEED population.json")
		return 2
	}
	f, err1 := time.Parse("2006-01-02", *from)
	t, err2 := time.Parse("2006-01-02", *to)
	if err1 != nil || err2 != nil || !t.After(f) {
		fmt.Fprintln(errw, "operating: -from and -to are dates, -to after -from")
		return 2
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(errw, "operating:", err)
		return 2
	}
	var pop controls.Population
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pop); err != nil {
		fmt.Fprintln(errw, "operating: population:", err)
		return 2
	}
	outcomes := controls.Operate(controls.Period{From: f, To: t}, pop, *seed)
	exceptions := 0
	for _, o := range outcomes {
		exceptions += len(o.Exceptions)
	}
	if *asJSON {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		e.Encode(outcomes)
	} else {
		fmt.Fprintf(out, "# Operating tests, %s to %s\n\n", *from, *to)
		fmt.Fprintf(out, "| Control | Frequency | Population | Sample | Exceptions |\n|---|---|---:|---:|---:|\n")
		for _, o := range outcomes {
			fmt.Fprintf(out, "| %s | %s | %d | %d | %d |\n", o.Control, o.Frequency, o.Population, len(o.Sample), len(o.Exceptions))
		}
		for _, o := range outcomes {
			for _, x := range o.Exceptions {
				fmt.Fprintf(out, "\n- **%s** %s", o.Control, x)
			}
		}
		if exceptions == 0 {
			fmt.Fprintln(out, "\nNo exceptions.")
		} else {
			fmt.Fprintf(out, "\n\n%d exceptions: fix each, write it down, and explain it in the management response.\n", exceptions)
		}
	}
	if exceptions > 0 {
		return 1
	}
	return 0
}
