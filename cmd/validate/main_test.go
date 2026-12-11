package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// fakeService answers /api/v0/check from a table.
func fakeService(t *testing.T, answers map[string]check.Report) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep, ok := answers[r.URL.Query().Get("host")]
		if !ok {
			w.WriteHeader(429)
			return
		}
		json.NewEncoder(w).Encode(rep)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFixtures(t *testing.T) {
	srv := fakeService(t, map[string]check.Report{
		"p256.fixtures.example.org": {Verdict: "fail", PQ: "yes"},
		"p384.fixtures.example.org": {Verdict: "pass", PQ: "yes"},
	})
	dir := t.TempDir()
	write := func(list []Fixture) string {
		p := filepath.Join(dir, "f.json")
		b, _ := json.Marshal(list)
		os.WriteFile(p, b, 0o644)
		return p
	}
	var out bytes.Buffer
	ok := write([]Fixture{{Host: "p256.fixtures.{domain}", Verdict: "fail", PQ: "yes"}, {Host: "p384.fixtures.{domain}", Verdict: "pass"}})
	if err := fixtures([]string{"-base", srv.URL, "-expect", ok, "-domain", "example.org"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	bad := write([]Fixture{{Host: "p256.fixtures.example.org", Verdict: "pass"}, {Host: "missing.example.org", Verdict: "pass"}})
	out.Reset()
	if err := fixtures([]string{"-base", srv.URL, "-expect", bad}, &out); !errors.Is(err, errCriterion) || strings.Count(out.String(), "FAIL") != 2 {
		t.Fatalf("mismatches not reported: %v\n%s", err, out.String())
	}
}

func TestBreadthSummary(t *testing.T) {
	timeout := []probe.Result{{ErrKind: "timeout"}, {ErrKind: "timeout"}}
	var rows []BreadthRow
	for i := 0; i < 98; i++ {
		rows = append(rows, rowFor("ok.example", check.Report{Verdict: "pass", PQ: "yes", DurationMS: float64(100 + i*10)}, 200, time.Second, nil))
	}
	rows = append(rows, rowFor("slow.example", check.Report{Problem: "no TLS handshake completed", Results: timeout}, 200, time.Second, nil))
	rows = append(rows, rowFor("err.example", check.Report{}, 0, time.Second, errors.New("connection reset")))
	s := summarise(rows)
	if s.Names != 100 || s.Completed != 98 || s.TimedOut != 1 || s.Errors != 1 || s.TimeoutPct != 1 {
		t.Fatalf("%+v", s)
	}
	// 98 values 100..1070 ms: the 95th percentile by nearest rank is the
	// 93rd value, 1020 ms.
	if s.P95 != 1020 || !s.Met() {
		t.Fatalf("p95 %v met %v", s.P95, s.Met())
	}
	rows = append(rows, rowFor("slow2.example", check.Report{Results: timeout}, 200, time.Second, nil),
		rowFor("slow3.example", check.Report{Results: timeout}, 200, time.Second, nil))
	if summarise(rows).Met() {
		t.Fatal("3 of 102 names timing out (2.9%) should not meet the criterion")
	}
}

func TestReadNames(t *testing.T) {
	p := filepath.Join(t.TempDir(), "names.txt")
	os.WriteFile(p, []byte("# Tranco\n1,google.com\n2,facebook.com\n\nexample.org\n"), 0o644)
	got, err := readNames(p, 2)
	if err != nil || strings.Join(got, " ") != "google.com facebook.com" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestLoadHoldsRate(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%50 == 0 {
			w.WriteHeader(500)
			return
		}
		time.Sleep(30 * time.Millisecond)
		json.NewEncoder(w).Encode(check.Report{Verdict: "pass"})
	}))
	defer srv.Close()
	r := runLoad(newClient(srv.URL, 5*time.Second), []string{"a.example", "b.example"}, 100, time.Second)
	if r.Sent < 95 || r.Sent > 105 || r.Errors != r.Sent/50 || r.P50 < 30 {
		t.Fatalf("%+v", r)
	}
	if r.Met() {
		t.Fatal("2% errors should not meet the 1% criterion")
	}
}
