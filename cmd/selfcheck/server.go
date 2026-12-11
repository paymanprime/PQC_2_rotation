package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/limit"
)

// Checker is satisfied by *check.Checker; tests substitute a fake.
type Checker interface {
	Check(ctx context.Context, host string) check.Report
}

type Server struct {
	Checker   Checker
	PerClient *limit.Limiter // checks per client address
	PerHost   *limit.Limiter // fresh checks per target hostname
	Inflight  chan struct{}  // concurrent checks per task
	CheckTime time.Duration  // overall budget for one check
	CacheTTL  time.Duration
	TrustXFF  bool     // true only behind the load balancer
	OptOut    []string // domains whose owners asked not to be checked (with subdomains)
	Log       *slog.Logger
	Page      *template.Template

	mu    sync.Mutex
	cache map[string]check.Report
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /check", s.check)
	mux.HandleFunc("GET /api/v0/check", s.check)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /about-probes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(aboutProbes))
	})
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("User-agent: *\nDisallow: /check\nDisallow: /api/\n"))
	})
	return headers(mux)
}

// headers sets the security headers on every response.
func headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer") // checked hostnames must not leak to other sites
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// clientAddr returns the visitor's address. Behind the load balancer the
// rightmost X-Forwarded-For entry is the one the load balancer appended;
// entries to its left are whatever the client sent and are not trusted.
func (s *Server) clientAddr(r *http.Request) string {
	if s.TrustXFF {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return a.String()
			}
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, nil, "")
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	host, err := guard.NormalizeHost(r.URL.Query().Get("host"))
	if err != nil {
		s.render(w, r, http.StatusBadRequest, nil, err.Error())
		return
	}
	for _, d := range s.OptOut {
		if host == d || strings.HasSuffix(host, "."+d) {
			s.render(w, r, http.StatusForbidden, nil, "the owner of this name has asked not to be checked")
			return
		}
	}
	if ok, wait := s.PerClient.Allow(s.clientAddr(r)); !ok {
		s.tooMany(w, r, wait, "too many checks from your address")
		return
	}
	s.mu.Lock()
	cached, hit := s.cache[host]
	s.mu.Unlock()
	if hit && time.Since(cached.CheckedAt) < s.CacheTTL {
		s.render(w, r, http.StatusOK, &cached, "")
		return
	}
	if ok, wait := s.PerHost.Allow(host); !ok {
		if hit {
			s.render(w, r, http.StatusOK, &cached, "")
			return
		}
		s.tooMany(w, r, wait, "that name was checked very recently")
		return
	}
	select {
	case s.Inflight <- struct{}{}:
		defer func() { <-s.Inflight }()
	case <-time.After(2 * time.Second):
		s.tooMany(w, r, 5*time.Second, "the service is busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.CheckTime)
	defer cancel()
	rep := s.Checker.Check(ctx, host)
	s.mu.Lock()
	if len(s.cache) > 10000 {
		s.cache = map[string]check.Report{}
	}
	s.cache[host] = rep
	s.mu.Unlock()
	s.Log.Info("check", "host", host, "verdict", rep.Verdict, "pq", rep.PQ, "ms", rep.DurationMS, "problem", rep.Problem)
	s.render(w, r, http.StatusOK, &rep, "")
}

func (s *Server) tooMany(w http.ResponseWriter, r *http.Request, wait time.Duration, msg string) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	s.render(w, r, http.StatusTooManyRequests, nil, msg)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, code int, rep *check.Report, msg string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if rep == nil {
			json.NewEncoder(w).Encode(map[string]string{"error": msg})
			return
		}
		json.NewEncoder(w).Encode(rep)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := s.Page.Execute(w, map[string]any{"Report": rep, "Message": msg}); err != nil {
		s.Log.Error("render", "err", fmt.Sprint(err))
	}
}
