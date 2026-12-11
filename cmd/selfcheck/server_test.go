package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/limit"
)

type fake struct{ calls atomic.Int32 }

func (f *fake) Check(_ context.Context, host string) check.Report {
	f.calls.Add(1)
	return check.Report{Host: host, CheckedAt: time.Now(), Verdict: "fail", PQ: "yes"}
}

func newServer(f *fake) *Server {
	return &Server{
		Checker: f, PerClient: limit.New(10, 3, 1000), PerHost: limit.New(2, 2, 1000),
		Inflight: make(chan struct{}, 4), CheckTime: time.Second, CacheTTL: time.Minute,
		TrustXFF: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Page: page,
		cache: map[string]check.Report{},
	}
}

func get(h http.Handler, path, xff string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestHeadersAndEscaping(t *testing.T) {
	h := newServer(&fake{}).Routes()
	w := get(h, "/", "")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") ||
		w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("headers: %v", w.Header())
	}
	w = get(h, "/check?host=%3Cscript%3E.example.com", "")
	if w.Code != 400 || strings.Contains(w.Body.String(), "<script>") {
		t.Fatalf("bad input: %d", w.Code)
	}
}

func TestCacheAndLimits(t *testing.T) {
	f := &fake{}
	h := newServer(f).Routes()
	for i := 0; i < 3; i++ {
		if w := get(h, "/api/v0/check?host=Example.com", "203.0.113.5"); w.Code != 200 {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	if f.calls.Load() != 1 {
		t.Fatalf("cache missed: %d probes for one name", f.calls.Load())
	}
	// The client burst is 3; the fourth request from the same address is refused.
	w := get(h, "/api/v0/check?host=example.com", "203.0.113.5")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("limit: %d", w.Code)
	}
	// A spoofed left-hand X-Forwarded-For entry does not change the key.
	if w := get(h, "/api/v0/check?host=example.com", "198.51.100.1, 203.0.113.5"); w.Code != 429 {
		t.Fatalf("spoofed XFF bypassed the limit: %d", w.Code)
	}
	var rep check.Report
	w = get(h, "/api/v0/check?host=example.org", "192.0.2.10")
	json.NewDecoder(w.Body).Decode(&rep)
	if rep.Host != "example.org" || rep.Verdict != "fail" {
		t.Fatalf("json: %+v", rep)
	}
}

func TestOptOut(t *testing.T) {
	f := &fake{}
	s := newServer(f)
	s.OptOut = []string{"example.net"}
	h := s.Routes()
	for _, host := range []string{"example.net", "www.example.net"} {
		if w := get(h, "/api/v0/check?host="+host, "192.0.2.1"); w.Code != 403 {
			t.Fatalf("%s: %d", host, w.Code)
		}
	}
	if w := get(h, "/api/v0/check?host=notexample.net", "192.0.2.1"); w.Code != 200 {
		t.Fatalf("suffix match too broad: %d", w.Code)
	}
	if f.calls.Load() != 1 {
		t.Fatalf("opted-out names were probed: %d", f.calls.Load())
	}
}
