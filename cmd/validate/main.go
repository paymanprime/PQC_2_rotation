// Command validate runs the Stage 0 staging validation against a deployed
// self-check and reports each result against the exit criteria for M1
// (Stage 0 plan, Sections 16 and 17).
//
//	validate fixtures -base https://staging.check.example.com -expect deploy/validation/fixtures.json
//	validate breadth  -base https://staging.check.example.com -names top1000.txt -rate 1 -out breadth.csv
//	validate load     -base https://staging.check.example.com -hosts p384.fixtures.example.com,... -rate 20 -duration 10m
//
// fixtures: every fixture gets its expected verdict and key exchange
// (criterion 2). breadth: over many real names, the 95th percentile of
// completed checks is under 3 s and under 2% of names time out entirely
// (criterion 4). load: a fixed rate held for the duration with under 1%
// errors (criterion 5; task CPU is read from CloudWatch). Each subcommand
// exits 1 when its criterion is not met.
//
// breadth and load go through the public API, so the staging service must
// run with the validation limits (deploy/terraform/stage0/env: the
// validation profile), or the per-client limit refuses them.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/check"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "fixtures":
		err = fixtures(os.Args[2:], os.Stdout)
	case "breadth":
		err = breadth(os.Args[2:], os.Stdout)
	case "load":
		err = load(os.Args[2:], os.Stdout)
	default:
		usage()
	}
	if errors.Is(err, errCriterion) {
		fmt.Fprintln(os.Stderr, "validate:", err)
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "validate:", err)
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: validate fixtures|breadth|load [flags]; see the package documentation")
	os.Exit(2)
}

var errCriterion = errors.New("exit criterion not met")

// client asks the deployed service for one check. It returns the report,
// the HTTP status and the wall time.
type client struct {
	base string
	http *http.Client
}

func newClient(base string, timeout time.Duration) *client {
	return &client{base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: timeout}}
}

func (c *client) check(ctx context.Context, host string) (check.Report, int, time.Duration, error) {
	t0 := time.Now()
	req, err := http.NewRequestWithContext(ctx, "GET", c.base+"/api/v0/check?host="+url.QueryEscape(host), nil)
	if err != nil {
		return check.Report{}, 0, 0, err
	}
	req.Header.Set("User-Agent", "rotation-autopilot-validate/1")
	resp, err := c.http.Do(req)
	if err != nil {
		return check.Report{}, 0, time.Since(t0), err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	d := time.Since(t0)
	if err != nil {
		return check.Report{}, resp.StatusCode, d, err
	}
	var rep check.Report
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &rep); err != nil {
			return rep, resp.StatusCode, d, fmt.Errorf("decoding report: %w", err)
		}
	}
	return rep, resp.StatusCode, d, nil
}

// Fixture is one staging endpoint with a known right answer (Table 20).
type Fixture struct {
	Host    string `json:"host"`
	Verdict string `json:"verdict"`
	PQ      string `json:"post_quantum,omitempty"` // empty: not checked
	Note    string `json:"note,omitempty"`
}

func fixtures(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("fixtures", flag.ExitOnError)
	base := fs.String("base", "", "base URL of the service")
	expect := fs.String("expect", "deploy/validation/fixtures.json", "expected results")
	domain := fs.String("domain", "", "replaces {domain} in fixture names")
	fs.Parse(args)
	if *base == "" {
		return errors.New("-base is required")
	}
	data, err := os.ReadFile(*expect)
	if err != nil {
		return err
	}
	var list []Fixture
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	c := newClient(*base, 30*time.Second)
	bad := 0
	for _, f := range list {
		host := strings.ReplaceAll(f.Host, "{domain}", *domain)
		rep, code, _, err := c.check(context.Background(), host)
		got := fmt.Sprintf("%s / %s", rep.Verdict, rep.PQ)
		ok := err == nil && code == 200 && rep.Verdict == f.Verdict && (f.PQ == "" || rep.PQ == f.PQ)
		if !ok {
			bad++
			if err != nil {
				got = err.Error()
			} else if code != 200 {
				got = fmt.Sprintf("HTTP %d", code)
			}
			if rep.Problem != "" {
				got += " (" + rep.Problem + ")"
			}
		}
		fmt.Fprintf(out, "%-4s %-40s want %s / %s, got %s\n", map[bool]string{true: "ok", false: "FAIL"}[ok], host, f.Verdict, orAny(f.PQ), got)
	}
	fmt.Fprintf(out, "%d of %d fixtures as expected\n", len(list)-bad, len(list))
	if bad > 0 {
		return fmt.Errorf("%w: %d fixtures differ", errCriterion, bad)
	}
	return nil
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// BreadthRow is one name of the breadth run.
type BreadthRow struct {
	Host       string
	Status     int
	Verdict    string
	PQ         string
	ServerMS   float64 // the check's own duration, as the service reports it
	WallMS     float64
	Handshakes int
	TimedOut   bool // every handshake timed out
	Problem    string
	Err        string
}

func breadth(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("breadth", flag.ExitOnError)
	base := fs.String("base", "", "base URL of the service")
	names := fs.String("names", "", "file with one hostname per line (or rank,hostname)")
	rate := fs.Float64("rate", 1, "checks per second")
	outFile := fs.String("out", "breadth.csv", "CSV of every result")
	limit := fs.Int("limit", 1000, "names to check")
	fs.Parse(args)
	if *base == "" || *names == "" {
		return errors.New("-base and -names are required")
	}
	hosts, err := readNames(*names, *limit)
	if err != nil {
		return err
	}
	c := newClient(*base, 30*time.Second)
	rows := make([]BreadthRow, len(hosts))
	var wg sync.WaitGroup
	tick := time.NewTicker(time.Duration(float64(time.Second) / *rate))
	defer tick.Stop()
	for i, h := range hosts {
		if i > 0 {
			<-tick.C
		}
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			rep, code, d, err := c.check(context.Background(), h)
			rows[i] = rowFor(h, rep, code, d, err)
		}(i, h)
	}
	wg.Wait()
	if err := writeCSV(*outFile, rows); err != nil {
		return err
	}
	s := summarise(rows)
	fmt.Fprint(out, s.String())
	if !s.Met() {
		return fmt.Errorf("%w: p95 %.0f ms (limit 3000), timed out %.1f%% (limit 2%%)", errCriterion, s.P95, s.TimeoutPct)
	}
	return nil
}

func rowFor(h string, rep check.Report, code int, d time.Duration, err error) BreadthRow {
	r := BreadthRow{Host: h, Status: code, Verdict: rep.Verdict, PQ: rep.PQ, ServerMS: rep.DurationMS,
		WallMS: float64(d.Microseconds()) / 1000, Handshakes: len(rep.Results), Problem: rep.Problem}
	if err != nil {
		r.Err = err.Error()
	}
	if len(rep.Results) > 0 {
		all := true
		for _, h := range rep.Results {
			if h.ErrKind != "timeout" {
				all = false
			}
		}
		r.TimedOut = all
	}
	return r
}

// Summary is the breadth run measured against criterion 4.
type Summary struct {
	Names, Completed, TimedOut, Errors int
	P50, P95, TimeoutPct               float64
	Verdicts                           map[string]int
	PQ                                 map[string]int
}

func summarise(rows []BreadthRow) Summary {
	s := Summary{Names: len(rows), Verdicts: map[string]int{}, PQ: map[string]int{}}
	var ms []float64
	for _, r := range rows {
		switch {
		case r.Err != "" || r.Status != 200:
			s.Errors++
		case r.TimedOut:
			s.TimedOut++
		}
		if r.Verdict != "" {
			s.Completed++
			ms = append(ms, r.ServerMS)
			s.Verdicts[r.Verdict]++
			s.PQ[r.PQ]++
		} else if r.Status == 200 {
			s.Verdicts["(no verdict)"]++
		}
	}
	s.P50, s.P95 = percentile(ms, 50), percentile(ms, 95)
	if s.Names > 0 {
		s.TimeoutPct = 100 * float64(s.TimedOut) / float64(s.Names)
	}
	return s
}

// Met reports whether the run meets criterion 4.
func (s Summary) Met() bool { return s.Completed > 0 && s.P95 < 3000 && s.TimeoutPct < 2 }

func (s Summary) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "names %d, completed %d, timed out entirely %d (%.1f%%), request errors %d\n",
		s.Names, s.Completed, s.TimedOut, s.TimeoutPct, s.Errors)
	fmt.Fprintf(&b, "check time of completed checks: median %.0f ms, 95th percentile %.0f ms\n", s.P50, s.P95)
	fmt.Fprintf(&b, "verdicts: %s\n", counts(s.Verdicts))
	fmt.Fprintf(&b, "post-quantum: %s\n", counts(s.PQ))
	return b.String()
}

func counts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || m[keys[i]] == m[keys[j]] && keys[i] < keys[j] })
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	i := int(p/100*float64(len(s))+0.5) - 1 // nearest rank
	if i < 0 {
		i = 0
	}
	if i >= len(s) {
		i = len(s) - 1
	}
	return s[i]
}

// readNames reads a ranked list such as the Tranco list ("1,google.com") or
// a plain list, skipping blanks and comments.
func readNames(path string, limit int) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, name, ok := strings.Cut(line, ","); ok {
			line = strings.TrimSpace(name)
		}
		out = append(out, line)
		if len(out) == limit {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no names", path)
	}
	return out, nil
}

func writeCSV(path string, rows []BreadthRow) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	w.Write([]string{"host", "status", "verdict", "post_quantum", "check_ms", "wall_ms", "handshakes", "timed_out", "problem", "error"})
	for _, r := range rows {
		w.Write([]string{r.Host, strconv.Itoa(r.Status), r.Verdict, r.PQ, fmt.Sprintf("%.1f", r.ServerMS),
			fmt.Sprintf("%.1f", r.WallMS), strconv.Itoa(r.Handshakes), strconv.FormatBool(r.TimedOut), r.Problem, r.Err})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadResult is the load test measured against criterion 5.
type LoadResult struct {
	Sent, OK, Errors int
	Codes            map[int]int
	P50, P95, P99    float64
	Achieved         float64
}

// Met reports whether the run meets criterion 5 (under 1% errors).
func (r LoadResult) Met() bool { return r.Sent > 0 && float64(r.Errors) < 0.01*float64(r.Sent) }

func load(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	base := fs.String("base", "", "base URL of the service")
	hostList := fs.String("hosts", "", "comma-separated hostnames to cycle through (our own fixtures only)")
	rate := fs.Float64("rate", 20, "requests per second, held regardless of response time")
	duration := fs.Duration("duration", 10*time.Minute, "how long to run")
	fs.Parse(args)
	if *base == "" || *hostList == "" {
		return errors.New("-base and -hosts are required")
	}
	hosts := strings.Split(*hostList, ",")
	r := runLoad(newClient(*base, 30*time.Second), hosts, *rate, *duration)
	fmt.Fprintf(out, "sent %d at %.1f/s, ok %d, errors %d (%.2f%%), status codes %v\n",
		r.Sent, r.Achieved, r.OK, r.Errors, 100*float64(r.Errors)/float64(max(r.Sent, 1)), r.Codes)
	fmt.Fprintf(out, "latency: median %.0f ms, 95th %.0f ms, 99th %.0f ms\n", r.P50, r.P95, r.P99)
	if !r.Met() {
		return fmt.Errorf("%w: %d errors in %d requests", errCriterion, r.Errors, r.Sent)
	}
	return nil
}

// runLoad sends requests at a fixed rate (an open loop: a slow response
// does not slow the sender), cycling through hosts.
func runLoad(c *client, hosts []string, rate float64, d time.Duration) LoadResult {
	res := LoadResult{Codes: map[int]int{}}
	var mu sync.Mutex
	var lat []float64
	var wg sync.WaitGroup
	start := time.Now()
	interval := time.Duration(float64(time.Second) / rate)
	for i := 0; time.Since(start) < d; i++ {
		next := start.Add(time.Duration(i) * interval)
		time.Sleep(time.Until(next))
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			_, code, dur, err := c.check(context.Background(), h)
			mu.Lock()
			defer mu.Unlock()
			res.Sent++
			res.Codes[code]++
			if err != nil || code != 200 {
				res.Errors++
				return
			}
			res.OK++
			lat = append(lat, float64(dur.Microseconds())/1000)
		}(hosts[i%len(hosts)])
	}
	wg.Wait()
	res.Achieved = float64(res.Sent) / time.Since(start).Seconds()
	res.P50, res.P95, res.P99 = percentile(lat, 50), percentile(lat, 95), percentile(lat, 99)
	return res
}
