// Command autopilot-verify judges a change in CI: it compares the tree
// before the change with the tree after it and fails the job if a
// cryptographic setting got weaker, lost post-quantum protection or stopped
// parsing. It reads only the two directories and writes only the reports
// it is asked for; it makes no network calls.
//
//	autopilot-verify -base ../base -head . -sarif verify.sarif -codequality gl-code-quality.json -summary summary.md
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/civerify"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

var version = "dev" // set at release: -ldflags "-X main.version=v1.0.0"

func main() {
	base := flag.String("base", "", "checkout of the target branch (before the change)")
	head := flag.String("head", ".", "checkout of the change")
	sarif := flag.String("sarif", "", "write a SARIF 2.1.0 log here")
	cq := flag.String("codequality", "", "write a GitLab Code Quality report here")
	summary := flag.String("summary", "", "write a Markdown summary here")
	jsonOut := flag.String("json", "", "write the full report as JSON here")
	failOnWarn := flag.Bool("fail-on-warn", false, "also fail when a weakly configured setting is introduced")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *base == "" {
		fmt.Fprintln(os.Stderr, "autopilot-verify: -base is required")
		os.Exit(2)
	}
	r, err := civerify.Judge(*base, *head, scanjob.Input{Now: time.Now(), Margin: 7 * 24 * time.Hour})
	if err != nil {
		fmt.Fprintln(os.Stderr, "autopilot-verify:", err)
		os.Exit(2)
	}
	write := func(path string, b []byte, err error) {
		if path == "" {
			return
		}
		if err == nil {
			err = os.WriteFile(path, b, 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "autopilot-verify:", err)
			os.Exit(2)
		}
	}
	s, err := r.SARIF(version)
	write(*sarif, s, err)
	c, err := r.CodeQuality()
	write(*cq, c, err)
	write(*summary, []byte(r.Markdown()), nil)
	j, err := json.MarshalIndent(r, "", "  ")
	write(*jsonOut, j, err)
	fmt.Print(r.Markdown())
	os.Exit(r.ExitCode(*failOnWarn))
}
