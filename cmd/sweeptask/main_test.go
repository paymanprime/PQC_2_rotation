package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/s3obj"
)

type bucket map[string][]byte

func (b bucket) Get(_ context.Context, _, key string) ([]byte, error) {
	if v, ok := b[key]; ok {
		return v, nil
	}
	return nil, s3obj.ErrNotFound
}

func (b bucket) Put(_ context.Context, _, key string, body []byte, _ string) error {
	b[key] = append([]byte(nil), body...)
	return nil
}

type fake map[string]string

func (f fake) Check(_ context.Context, host string) check.Report {
	return check.Report{Host: host, Verdict: f[host], CheckedAt: time.Now()}
}

// Two runs: the first has nothing to compare with; the second finds the
// name that got worse and keeps both runs.
func TestTwoRuns(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := bucket{"targets.csv": []byte("tenant,host\nacme,api.example.com\nacme,www.example.com\nbeta,bad host\n")}
	cfg, err := load(func(k string) string { return map[string]string{"SWEEP_BUCKET": "b", "RUN_KIND": "rehearsal"}[k] })
	if err != nil {
		t.Fatal(err)
	}
	t1 := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	if err := runSweep(context.Background(), cfg, b, fake{"api.example.com": "pass", "www.example.com": "fail"}, t1, log); err != nil {
		t.Fatal(err)
	}
	if err := runSweep(context.Background(), cfg, b, fake{"api.example.com": "fail", "www.example.com": "pass"}, t1.AddDate(0, 0, 7), log); err != nil {
		t.Fatal(err)
	}
	var sum struct {
		Kind     string
		Skipped  []string
		Changed  int
		Worsened []struct{ Host, Previous, Verdict string }
	}
	if err := json.Unmarshal(b["runs/latest/summary.json"], &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Kind != "rehearsal" || sum.Changed != 2 || len(sum.Worsened) != 1 || sum.Worsened[0].Host != "api.example.com" || len(sum.Skipped) != 1 {
		t.Fatalf("%+v", sum)
	}
	for _, k := range []string{"runs/rehearsal-20270301T090000Z/report.csv", "runs/rehearsal-20270308T090000Z/rows.json"} {
		if _, ok := b[k]; !ok {
			t.Fatalf("%s not written", k)
		}
	}
	if !strings.Contains(string(b["runs/rehearsal-20270308T090000Z/report.csv"]), "acme,api.example.com,fail,pass,true") {
		t.Fatalf("csv:\n%s", b["runs/rehearsal-20270308T090000Z/report.csv"])
	}
	delete(b, "targets.csv")
	if err := runSweep(context.Background(), cfg, b, fake{}, t1, log); !errors.Is(err, s3obj.ErrNotFound) {
		t.Fatalf("missing target list: %v", err)
	}
	if _, err := load(func(k string) string { return map[string]string{"RUN_KIND": "Deadline Day", "PARALLEL": "0"}[k] }); err == nil ||
		!strings.Contains(err.Error(), "SWEEP_BUCKET") || !strings.Contains(err.Error(), "RUN_KIND") || !strings.Contains(err.Error(), "PARALLEL") {
		t.Fatalf("bad config: %v", err)
	}
}
