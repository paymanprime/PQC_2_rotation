// Command autopilot is the Stage 1 tool design partners run on their own
// machines: scan a working tree, rank what the deadline makes urgent, write
// the change, verify it, and keep the evidence. Nothing leaves the machine
// unless the user uploads the evidence bundle.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/chain/chromeroots"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/deadline"
	"github.com/paymanprime/rotation_pqc/internal/evidence"
	"github.com/paymanprime/rotation_pqc/internal/queue"
	"github.com/paymanprime/rotation_pqc/internal/sweep"
	"github.com/paymanprime/rotation_pqc/internal/template"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

var version = "0.1.0-dev" // set by the release build with -ldflags

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `usage: autopilot <command> [flags] [path]
  scan      find certificates whose issuance a file controls; rank by deadline
  fix       write the change for one finding (keeps the original for rollback)
  verify    run V1, V7 and V8 on a change
  evidence  write the evidence bundle for a change
  rollback  restore the files a change edited
  sweep     re-probe a list of endpoints (deadline-day tooling)
  deadline  compute the last safe issuance date
  version   print the version`

type common struct {
	now     time.Time
	margin  time.Duration
	acmJSON []string
	jsonOut bool
	root    string
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func flags(name string, stderr io.Writer, extra func(*flag.FlagSet)) (*flag.FlagSet, *common, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	c := &common{}
	now := fs.String("now", "", "evaluate as of this date (YYYY-MM-DD); default today")
	fs.DurationVar(&c.margin, "margin", 7*deadline.Day, "time kept in hand before a deadline")
	fs.Var((*multi)(&c.acmJSON), "acm-json", "output of 'aws acm describe-certificate' (repeatable)")
	fs.BoolVar(&c.jsonOut, "json", false, "print JSON")
	if extra != nil {
		extra(fs)
	}
	return fs, c, now
}

func (c *common) parse(fs *flag.FlagSet, now *string, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	c.now = time.Now().UTC()
	if *now != "" {
		t, err := time.Parse("2006-01-02", *now)
		if err != nil {
			return err
		}
		c.now = t
	}
	c.root = "."
	if fs.NArg() > 0 {
		c.root = fs.Arg(0)
	}
	return nil
}

func (c *common) items() ([]queue.Item, []string, error) {
	res, err := collect.Scan(c.root)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range c.acmJSON {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		fs, err := collect.ACMDescribe(p, b)
		if err != nil {
			return nil, nil, err
		}
		res.Findings = append(res.Findings, fs...)
	}
	return queue.Build(catalogue.Seed(), res.Findings, queue.Options{Now: c.now, Margin: c.margin}), res.Skipped, nil
}

func find(items []queue.Item, id string) (queue.Item, error) {
	for _, it := range items {
		if it.Finding.ID == id {
			return it, nil
		}
	}
	return queue.Item{}, fmt.Errorf("no finding %q: run scan", id)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "scan":
		err = cmdScan(args[1:], stdout, stderr)
	case "fix":
		err = cmdFix(args[1:], stdout, stderr)
	case "verify":
		err = cmdVerify(args[1:], stdout, stderr)
	case "evidence":
		err = cmdEvidence(args[1:], stdout, stderr)
	case "rollback":
		err = cmdRollback(args[1:], stdout, stderr)
	case "sweep":
		err = cmdSweep(args[1:], stdout, stderr)
	case "deadline":
		err = cmdDeadline(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, "autopilot", version, template.Version)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "autopilot:", err)
		}
		return 1
	}
	return 0
}

func cmdScan(args []string, stdout, stderr io.Writer) error {
	fs, c, now := flags("scan", stderr, nil)
	if err := c.parse(fs, now, args); err != nil {
		return err
	}
	items, skipped, err := c.items()
	if err != nil {
		return err
	}
	if c.jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Items   []queue.Item `json:"items"`
			Skipped []string     `json:"skipped,omitempty"`
		}{items, skipped})
	}
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tDUE\tSTATUS\tCLIENT\tSUBJECT\tKEY\tTARGET\tWHERE")
	for _, it := range items {
		due := "-"
		if !it.Due.IsZero() {
			due = it.Due.Format("2006-01-02")
		}
		target := it.Target
		switch it.Status {
		case "compliant":
			target = "-"
		case "unknown":
			target = "measure"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s:%d\n", it.Finding.ID, due, it.Status, it.Finding.Client,
			it.Finding.Subject, it.Finding.KeyType, target, it.Finding.File, it.Finding.Line)
	}
	tw.Flush()
	for _, s := range skipped {
		fmt.Fprintln(stdout, "skipped:", s)
	}
	return nil
}

func stateDir(root, id string) string { return filepath.Join(root, ".autopilot", id) }

// state is what fix keeps in .autopilot/ID/change.json: the change, and the
// hash of each file as fix wrote it, so rollback can tell whether anyone
// has edited the file since.
type state struct {
	template.Change
	Written map[string]string `json:"written_sha256,omitempty"`
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func saveChange(root string, c template.Change) error {
	dir := stateDir(root, c.FindingID)
	if err := os.MkdirAll(dir, 0o755); err != nil { // a command-only change has no files to create it
		return err
	}
	st := state{Change: c, Written: map[string]string{}}
	for _, f := range c.Files {
		p := filepath.Join(dir, "before", f.Path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(f.Before), 0o600); err != nil {
			return err
		}
		st.Written[f.Path] = sha(f.After)
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(filepath.Join(dir, "change.json"), b, 0o644)
}

func loadChange(root, id string) (state, error) {
	var st state
	b, err := os.ReadFile(filepath.Join(stateDir(root, id), "change.json"))
	if err != nil {
		return st, fmt.Errorf("no change for %s: run fix first", id)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	for i := range st.Files {
		before, err := os.ReadFile(filepath.Join(stateDir(root, id), "before", st.Files[i].Path))
		if err != nil {
			return st, err
		}
		after, err := os.ReadFile(filepath.Join(root, st.Files[i].Path))
		if err != nil {
			return st, err
		}
		st.Files[i].Before, st.Files[i].After = string(before), string(after)
	}
	return st, nil
}

func cmdFix(args []string, stdout, stderr io.Writer) error {
	var id, target string
	fs, c, now := flags("fix", stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&id, "finding", "", "finding ID from scan")
		fs.StringVar(&target, "target", "", "override the target key type")
	})
	if err := c.parse(fs, now, args); err != nil {
		return err
	}
	items, _, err := c.items()
	if err != nil {
		return err
	}
	it, err := find(items, id)
	if err != nil {
		return err
	}
	switch {
	case target != "":
		it.Target = target
	case it.Status == "unknown":
		return fmt.Errorf("finding %s: nothing is known about this CA's chain for %s; probe the served chain or measure in the lab first, or pass -target", id, it.Finding.KeyType)
	case it.Status == "compliant":
		return fmt.Errorf("finding %s is already compliant", id)
	}
	if _, err := os.Stat(filepath.Join(stateDir(c.root, id), "change.json")); err == nil {
		return fmt.Errorf("finding %s already has a change in %s; verify it, or roll it back before making another", id, stateDir(c.root, id))
	}
	ch, err := template.Make(c.root, it)
	if err != nil {
		return err
	}
	if err := saveChange(c.root, ch); err != nil {
		return err
	}
	for _, f := range ch.Files {
		if err := os.WriteFile(filepath.Join(c.root, f.Path), []byte(f.After), 0o644); err != nil {
			return err
		}
		fmt.Fprint(stdout, verify.Unified(f.Path, f.Before, f.After))
	}
	fmt.Fprintf(stdout, "\nchange %s: %s -> %s. After merging and deploying, run:\n", ch.FindingID, ch.From, ch.Target)
	for _, cmd := range ch.Commands {
		fmt.Fprintln(stdout, "  "+cmd)
	}
	for _, n := range ch.Notes {
		fmt.Fprintln(stdout, "note: "+n)
	}
	return nil
}

// baseline rebuilds the tree as it was before the change, in a temporary
// directory, so the verifier compares against the original.
func baseline(root string, ch template.Change) (string, error) {
	tmp, err := os.MkdirTemp("", "autopilot-base-")
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if d.Name() == ".autopilot" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(tmp, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(tmp, rel), b, 0o644)
	})
	for _, f := range ch.Files {
		if err == nil {
			err = os.WriteFile(filepath.Join(tmp, f.Path), []byte(f.Before), 0o644)
		}
	}
	return tmp, err
}

func runVerify(c *common, id string) (queue.Item, template.Change, []verify.Result, error) {
	st, err := loadChange(c.root, id)
	ch := st.Change
	if err != nil {
		return queue.Item{}, ch, nil, err
	}
	base, err := baseline(c.root, ch)
	if err != nil {
		return queue.Item{}, ch, nil, err
	}
	defer os.RemoveAll(base)
	bc := *c
	bc.root = base
	items, _, err := bc.items()
	if err != nil {
		return queue.Item{}, ch, nil, err
	}
	it, err := find(items, id)
	if err != nil {
		return it, ch, nil, err
	}
	lab, err := verify.NewLab()
	if err != nil {
		return it, ch, nil, err
	}
	remake := func(changed string) (template.Change, error) {
		cc := *c
		cc.root = changed
		items, _, err := cc.items()
		if err != nil {
			return template.Change{}, err
		}
		for _, x := range items {
			if x.Finding.Client == it.Finding.Client && x.Finding.File == it.Finding.File && x.Finding.Subject == it.Finding.Subject {
				x.Target = ch.Target
				return template.Make(changed, x)
			}
		}
		return template.Change{}, fmt.Errorf("finding gone after the change")
	}
	name := strings.Split(it.Finding.Subject, ",")[0]
	if !strings.Contains(name, ".") {
		name = "lab.example.test"
	}
	res := []verify.Result{
		verify.V1(base, ch, it.Finding.Subject),
		verify.V7(lab, catalogue.Seed(), it.Finding.CA, it.Finding.KeyType, ch.Target, name, catalogue.Chrome),
		verify.V8(base, ch, remake),
	}
	return it, ch, res, nil
}

func cmdVerify(args []string, stdout, stderr io.Writer) error {
	var id string
	fs, c, now := flags("verify", stderr, func(fs *flag.FlagSet) { fs.StringVar(&id, "finding", "", "finding ID") })
	if err := c.parse(fs, now, args); err != nil {
		return err
	}
	_, _, res, err := runVerify(c, id)
	if err != nil {
		return err
	}
	failed := 0
	for _, r := range res {
		mark := "pass"
		if !r.Pass {
			mark, failed = "FAIL", failed+1
		}
		fmt.Fprintf(stdout, "%-4s %-24s %s\n", mark, r.Property, r.Detail)
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	os.WriteFile(filepath.Join(stateDir(c.root, id), "results.json"), b, 0o644)
	if failed > 0 {
		return fmt.Errorf("%d properties failed", failed)
	}
	return nil
}

func cmdEvidence(args []string, stdout, stderr io.Writer) error {
	var id, out, closure string
	fs, c, now := flags("evidence", stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&id, "finding", "", "finding ID")
		fs.StringVar(&out, "o", "", "output file (default stdout)")
		fs.StringVar(&closure, "closure", "", "self-check JSON for the name after renewal, to close the record")
	})
	if err := c.parse(fs, now, args); err != nil {
		return err
	}
	it, ch, res, err := runVerify(c, id)
	if err != nil {
		return err
	}
	b := evidence.New("autopilot "+version, c.now, it, ch, res)
	if closure != "" {
		raw, err := os.ReadFile(closure)
		if err != nil {
			return err
		}
		var rep check.Report
		if err := json.Unmarshal(raw, &rep); err != nil {
			return err
		}
		cl := evidence.Closure{Host: rep.Host, CheckedAt: rep.CheckedAt, Verdict: rep.Verdict}
		if len(rep.Chains) > 0 {
			cl.KeyType = rep.Chains[0].LeafKey
			if len(rep.Chains[0].ServedPaths) > 0 {
				for _, ca := range rep.Chains[0].ServedPaths[0] {
					cl.Chain = append(cl.Chain, ca.Subject+" ("+ca.Key+")")
				}
			}
		}
		b.Close(cl)
	}
	data := b.Marshal()
	if out == "" {
		_, err = stdout.Write(data)
		return err
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s (digest %s)\n", out, b.Digest)
	return nil
}

func cmdRollback(args []string, stdout, stderr io.Writer) error {
	var id string
	var force bool
	fs, c, now := flags("rollback", stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&id, "finding", "", "finding ID")
		fs.BoolVar(&force, "force", false, "restore even if a file was edited after fix")
	})
	if err := c.parse(fs, now, args); err != nil {
		return err
	}
	st, err := loadChange(c.root, id)
	if err != nil {
		return err
	}
	// Restoring a file someone has edited since fix would silently discard
	// their edit; say which file and stop unless told otherwise.
	for _, f := range st.Files {
		if want, ok := st.Written[f.Path]; ok && sha(f.After) != want && !force {
			return fmt.Errorf("%s has changed since fix wrote it; restore it by hand, or pass -force to discard the edit", f.Path)
		}
	}
	for _, f := range st.Files {
		if err := os.WriteFile(filepath.Join(c.root, f.Path), []byte(f.Before), 0o644); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "restored", f.Path)
	}
	// The change is undone, so its state goes too and fix can run again.
	if err := os.RemoveAll(stateDir(c.root, id)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "change %s rolled back\n", id)
	return nil
}

func cmdSweep(args []string, stdout, stderr io.Writer) error {
	var targets, prev, out, csvOut string
	var parallel int
	fs := flag.NewFlagSet("sweep", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&targets, "targets", "", "CSV of tenant,host")
	fs.StringVar(&prev, "previous", "", "rows JSON from the previous run")
	fs.StringVar(&out, "out", "sweep.json", "rows JSON to write")
	fs.StringVar(&csvOut, "csv", "", "per-tenant CSV report to write")
	fs.IntVar(&parallel, "parallel", 32, "checks in flight")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := os.Open(targets)
	if err != nil {
		return err
	}
	ts, skipped, err := sweep.ReadTargets(f)
	f.Close()
	if err != nil {
		return err
	}
	for _, s := range skipped {
		fmt.Fprintln(stderr, "skipping", s)
	}
	previous := map[string]sweep.Row{}
	if prev != "" {
		b, err := os.ReadFile(prev)
		switch {
		case errors.Is(err, os.ErrNotExist):
			fmt.Fprintf(stderr, "no previous run at %s: nothing to compare with\n", prev)
		case err != nil:
			return err
		default:
			if previous, err = sweep.ReadPrevious(b); err != nil {
				return err
			}
		}
	}
	store, err := chain.LoadChrome(chromeroots.Certs, chromeroots.Textproto)
	if err != nil {
		return err
	}
	checker := sweep.NewChecker(store, catalogue.Chrome, os.Getenv("PROBE_IPV6") == "1" || os.Getenv("PROBE_IPV6") == "true", netip.Prefix{})
	rows, sum := sweep.Run(context.Background(), checker, ts, parallel, previous)
	b, _ := json.MarshalIndent(rows, "", "  ")
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return err
	}
	if csvOut != "" {
		cf, err := os.Create(csvOut)
		if err != nil {
			return err
		}
		defer cf.Close()
		if err := sweep.WriteCSV(cf, rows); err != nil {
			return err
		}
	}
	s, _ := json.MarshalIndent(sum, "", "  ")
	fmt.Fprintln(stdout, string(s))
	return nil
}

func cmdDeadline(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("deadline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	d := fs.String("ca-deadline", "2027-03-15", "date the CA stops being trusted")
	v := fs.Int("validity", 90, "certificate validity in days")
	r := fs.Int("renew-before", 30, "days before expiry the client renews")
	if err := fs.Parse(args); err != nil {
		return err
	}
	t, err := time.Parse("2006-01-02", *d)
	if err != nil {
		return err
	}
	l := deadline.LastSafeIssue(t, time.Duration(*v)*deadline.Day, time.Duration(*r)*deadline.Day)
	fmt.Fprintf(stdout, "last safe issuance: %s (a certificate issued later is still in service on %s)\n", l.Format("2006-01-02 15:04 MST"), *d)
	return nil
}
