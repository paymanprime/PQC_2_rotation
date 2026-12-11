// Command sweeptask is the scheduled deadline-day sweep (Stage 1, M3): it
// reads the target list and the previous run's rows from the sweep bucket,
// re-checks every name, and writes the rows, the summary and the
// per-tenant CSV under runs/<kind>-<time>/, then marks them as the latest.
// The bucket is versioned, so overwriting "latest" loses nothing.
//
// Environment: SWEEP_BUCKET; optional TARGETS_KEY (targets.csv), RUN_KIND
// (manual), AWS_REGION (us-east-1), PARALLEL (32), PROBE_IPV6,
// PROBE_EGRESS_IPV6, DEADLINE.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awssig"
	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/chain/chromeroots"
	"github.com/paymanprime/rotation_pqc/internal/s3obj"
	"github.com/paymanprime/rotation_pqc/internal/selfcheck"
	"github.com/paymanprime/rotation_pqc/internal/sweep"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := load(os.Getenv)
	if err == nil {
		var creds awssig.Provider
		if creds, err = awssig.FromEnvironment(os.Getenv); err == nil {
			store := &s3obj.Client{Creds: creds, Region: cfg.region}
			roots, lerr := chain.LoadChrome(chromeroots.Certs, chromeroots.Textproto)
			if err = lerr; err == nil {
				err = runSweep(context.Background(), cfg, store, sweep.NewChecker(roots, cfg.deadline, cfg.ipv6, cfg.own), time.Now().UTC(), log)
			}
		}
	}
	if err != nil {
		log.Error("sweep failed", "err", err.Error())
		os.Exit(1)
	}
}

type config struct {
	bucket, targetsKey, kind, region string
	parallel                         int
	ipv6                             bool
	own                              netip.Prefix // PROBE_EGRESS_IPV6: our own network, refused as a target
	deadline                         time.Time
}

var kindRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

func load(getenv func(string) string) (config, error) {
	c := config{bucket: getenv("SWEEP_BUCKET"), targetsKey: getenv("TARGETS_KEY"), kind: getenv("RUN_KIND"),
		region: getenv("AWS_REGION"), parallel: 32, deadline: selfcheck.DefaultDeadline,
		ipv6: getenv("PROBE_IPV6") == "1" || getenv("PROBE_IPV6") == "true"}
	var errs []error
	if c.bucket == "" {
		errs = append(errs, errors.New("SWEEP_BUCKET is required"))
	}
	if c.targetsKey == "" {
		c.targetsKey = "targets.csv"
	}
	if c.kind == "" {
		c.kind = "manual"
	}
	if !kindRe.MatchString(c.kind) {
		errs = append(errs, fmt.Errorf("RUN_KIND=%q: want lower-case letters, digits and hyphens", c.kind))
	}
	if c.region == "" {
		c.region = "us-east-1"
	}
	if v := getenv("PARALLEL"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 256 {
			errs = append(errs, fmt.Errorf("PARALLEL=%q: want 1 to 256", v))
		}
		c.parallel = n
	}
	if v := getenv("PROBE_EGRESS_IPV6"); v != "" {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("PROBE_EGRESS_IPV6=%q: want a prefix", v))
		}
		c.own = p.Masked()
	}
	if v := getenv("DEADLINE"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			errs = append(errs, fmt.Errorf("DEADLINE=%q: want RFC 3339", v))
		}
		c.deadline = t.UTC()
	}
	return c, errors.Join(errs...)
}

type objects interface {
	Get(ctx context.Context, bucket, key string) ([]byte, error)
	Put(ctx context.Context, bucket, key string, body []byte, contentType string) error
}

func runSweep(ctx context.Context, cfg config, s objects, checker sweep.Checker, now time.Time, log *slog.Logger) error {
	raw, err := s.Get(ctx, cfg.bucket, cfg.targetsKey)
	if err != nil {
		return fmt.Errorf("target list %s: %w", cfg.targetsKey, err)
	}
	targets, skipped, err := sweep.ReadTargets(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("target list: %w", err)
	}
	if len(targets) == 0 {
		return errors.New("target list has no names")
	}
	previous := map[string]sweep.Row{}
	switch raw, err := s.Get(ctx, cfg.bucket, "runs/latest/rows.json"); {
	case errors.Is(err, s3obj.ErrNotFound):
		log.Info("no previous run: nothing to compare with")
	case err != nil:
		return fmt.Errorf("previous run: %w", err)
	default:
		if previous, err = sweep.ReadPrevious(raw); err != nil {
			return fmt.Errorf("previous run: %w", err)
		}
	}
	rows, sum := sweep.Run(ctx, checker, targets, cfg.parallel, previous)
	rowsJSON, _ := json.MarshalIndent(rows, "", " ")
	sumJSON, _ := json.MarshalIndent(struct {
		Kind    string    `json:"kind"`
		Started time.Time `json:"started"`
		Skipped []string  `json:"skipped,omitempty"`
		sweep.Summary
	}{cfg.kind, now, skipped, sum}, "", " ")
	var csvBuf bytes.Buffer
	if err := sweep.WriteCSV(&csvBuf, rows); err != nil {
		return err
	}
	dir := "runs/" + cfg.kind + "-" + now.Format("20060102T150405Z") + "/"
	for _, o := range []struct {
		key, ctype string
		body       []byte
	}{
		{dir + "rows.json", "application/json", rowsJSON},
		{dir + "summary.json", "application/json", sumJSON},
		{dir + "report.csv", "text/csv", csvBuf.Bytes()},
		// Written last: the next run compares with these only once the whole run is stored.
		{"runs/latest/summary.json", "application/json", sumJSON},
		{"runs/latest/rows.json", "application/json", rowsJSON},
	} {
		if err := s.Put(ctx, cfg.bucket, o.key, o.body, o.ctype); err != nil {
			return fmt.Errorf("writing %s: %w", o.key, err)
		}
	}
	worse := make([]string, 0, len(sum.Worsened))
	for _, r := range sum.Worsened {
		worse = append(worse, r.Tenant+"/"+r.Host+": "+r.Previous+" -> "+r.Verdict)
	}
	// The line the deadline-day alarm and the runbook read.
	log.Info("sweep done", "kind", cfg.kind, "run", dir, "targets", sum.Targets, "skipped", len(skipped), "seconds", sum.Seconds,
		"by_verdict", sum.ByVerdict, "changed", sum.Changed, "worsened", len(sum.Worsened), "worsened_names", worse)
	return nil
}
