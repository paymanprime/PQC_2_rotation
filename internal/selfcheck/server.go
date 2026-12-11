package selfcheck

import (
	"context"
	"encoding/json"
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
)

// Checker is satisfied by *check.Checker; tests substitute a fake.
type Checker interface {
	Check(ctx context.Context, host string) check.Report
}

// Allower is a rate limit: *limit.Limiter in memory, the database's
// take_token shared by every task from Stage 1, or both (Both).
type Allower interface {
	Allow(key string) (bool, time.Duration)
}

// Server answers the public pages and the JSON API. It holds no state that
// matters: the cache lives in memory, and a restart loses nothing a visitor
// cannot get back by asking again. Alert sign-ups, shared limits and the
// opt-out list live in the database when one is configured.
type Server struct {
	Checker   Checker
	PerClient Allower       // checks and sign-ups per client address
	PerHost   Allower       // fresh checks per target hostname
	Inflight  chan struct{} // concurrent checks per task
	CheckTime time.Duration // overall budget for one check
	CacheTTL  time.Duration // 0 disables the cache and the sharing of concurrent checks (load tests)
	TrustXFF  bool          // true only behind the load balancer
	OptOut    []string      // domains whose owners asked not to be checked (with subdomains)
	OptOutDB  *OptOutList   // the same, kept in the database; nil without one
	Watch     *Watching     // alert sign-up; nil when no database is configured
	Log       *slog.Logger
	Web       *Web
	Now       func() time.Time

	mu       sync.Mutex
	cache    map[string]check.Report
	inflight map[string]*call // one probe per name at a time; later callers wait for it
}

type call struct {
	done chan struct{}
	rep  check.Report
	ok   bool // false when the check never got a slot
}

// cacheMax bounds the result cache. Entries older than CacheTTL are swept
// when the map reaches this size; if every entry is fresh, the map is reset.
const cacheMax = 10000

func (s *Server) Routes() http.Handler {
	if s.Now == nil {
		s.Now = time.Now
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /check", s.check)
	mux.HandleFunc("GET /api/v0/check", s.check)
	mux.HandleFunc("POST /watch", s.watch)
	mux.HandleFunc("GET /confirm", s.linkPage("confirm"))
	mux.HandleFunc("POST /confirm", s.linkApply("confirm"))
	mux.HandleFunc("GET /unsubscribe", s.linkPage("unsubscribe"))
	mux.HandleFunc("POST /unsubscribe", s.linkApply("unsubscribe"))
	mux.HandleFunc("GET /about-probes", s.static("probes"))
	mux.HandleFunc("GET /privacy", s.static("privacy"))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("User-agent: *\nDisallow: /check\nDisallow: /api/\nDisallow: /confirm\nDisallow: /unsubscribe\n"))
	})
	mux.Handle("GET /static/", s.Web.Static())
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.renderError(w, r, http.StatusNotFound, "there is nothing at this address")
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
		// Checked hostnames must not leak to other sites. "same-origin" rather
		// than "no-referrer": with no-referrer, browsers send "Origin: null" on
		// our own form posts, and the sign-up's cross-site check needs the origin.
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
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
				return a.Unmap().String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	s.Web.Render(w, s.Log, http.StatusOK, "home", PageData{})
}

func (s *Server) static(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.Web.Render(w, s.Log, http.StatusOK, name, PageData{})
	}
}

func (s *Server) optedOut(host string) bool {
	return covers(s.OptOut, host) || s.OptOutDB.Covers(host)
}

// covers reports whether host is one of domains or a subdomain of one.
func covers(domains []string, host string) bool {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("host")
	host, err := guard.NormalizeHost(raw)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if s.optedOut(host) {
		s.Log.Info("refused", "reason", "opt-out", "host", host)
		s.renderError(w, r, http.StatusForbidden, "the owner of this name has asked not to be checked")
		return
	}
	if ok, wait := s.PerClient.Allow(s.clientAddr(r)); !ok {
		s.Log.Info("limited", "reason", "client")
		s.tooMany(w, r, wait, "too many checks from your address; please wait a minute")
		return
	}
	rep, shared, refused, wait := s.lookup(r.Context(), host)
	switch refused {
	case "":
		s.renderReport(w, r, &rep, shared)
	case "host":
		s.tooMany(w, r, wait, "that name was checked very recently; try again shortly")
	default:
		s.tooMany(w, r, wait, "the service is busy; please try again in a few seconds")
	}
}

// lookup returns a result for host: from the cache, from a check of the
// same name already running, or from a fresh check if the name's own limit
// allows one (and if not, from a cached result of any age). refused is
// "host" or "busy" when there is no result; wait is how long to wait.
func (s *Server) lookup(ctx context.Context, host string) (rep check.Report, shared bool, refused string, wait time.Duration) {
	if rep, ok := s.cached(host); ok {
		return rep, true, "", 0
	}
	// A check of this name already running answers this request too, without
	// spending the name's budget.
	if rep, found, ok := s.join(ctx, host); found {
		if !ok {
			return rep, false, "busy", 5 * time.Second
		}
		return rep, true, "", 0
	}
	if ok, wait := s.PerHost.Allow(host); !ok {
		if rep, ok := s.cachedAny(host); ok {
			return rep, true, "", 0
		}
		s.Log.Info("limited", "reason", "host", "host", host)
		return rep, false, "host", wait
	}
	rep, shared, ok := s.run(ctx, host)
	if !ok {
		s.Log.Info("limited", "reason", "busy")
		return rep, false, "busy", 5 * time.Second
	}
	return rep, shared, "", 0
}

// join waits for a check of host that is already running. found is false
// when none is.
func (s *Server) join(ctx context.Context, host string) (rep check.Report, found, ok bool) {
	if s.CacheTTL <= 0 {
		return check.Report{}, false, false // load tests: every request is its own check
	}
	s.mu.Lock()
	c, running := s.inflight[host]
	s.mu.Unlock()
	if !running {
		return check.Report{}, false, false
	}
	select {
	case <-c.done:
		return c.rep, true, c.ok
	case <-ctx.Done():
		return check.Report{}, true, false
	}
}

// run checks host, or waits for a check of the same name that started in
// the meantime. It reports false when no check slot came free within 2
// seconds.
func (s *Server) run(ctx context.Context, host string) (rep check.Report, shared, ok bool) {
	s.mu.Lock()
	if c, running := s.inflight[host]; running && s.CacheTTL > 0 {
		s.mu.Unlock()
		select {
		case <-c.done:
			return c.rep, true, c.ok
		case <-ctx.Done():
			return check.Report{}, false, false
		}
	}
	c := &call{done: make(chan struct{})}
	if s.CacheTTL > 0 {
		if s.inflight == nil {
			s.inflight = map[string]*call{}
		}
		s.inflight[host] = c
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.inflight[host] == c {
			delete(s.inflight, host)
		}
		s.mu.Unlock()
		close(c.done)
	}()

	select {
	case s.Inflight <- struct{}{}:
		defer func() { <-s.Inflight }()
	case <-time.After(2 * time.Second):
		return check.Report{}, false, false
	case <-ctx.Done():
		return check.Report{}, false, false
	}
	// The check runs to its own deadline even if this visitor leaves, so
	// that anyone waiting on the same name gets the result.
	cctx, cancel := context.WithTimeout(context.Background(), s.CheckTime)
	defer cancel()
	c.rep, c.ok = s.Checker.Check(cctx, host), true
	s.store(host, c.rep)
	s.logCheck(c.rep)
	return c.rep, false, true
}

func (s *Server) cached(host string) (check.Report, bool) {
	if s.CacheTTL <= 0 {
		return check.Report{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rep, ok := s.cache[host]
	if !ok || s.Now().Sub(rep.CheckedAt) >= s.CacheTTL {
		return check.Report{}, false
	}
	return rep, true
}

// cachedAny returns a cached result of any age; it is used only when the
// name's own limit refuses a fresh check.
func (s *Server) cachedAny(host string) (check.Report, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rep, ok := s.cache[host]
	return rep, ok
}

func (s *Server) store(host string, rep check.Report) {
	if s.CacheTTL <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		s.cache = map[string]check.Report{}
	}
	if len(s.cache) >= cacheMax {
		now := s.Now()
		for k, v := range s.cache {
			if now.Sub(v.CheckedAt) >= s.CacheTTL {
				delete(s.cache, k)
			}
		}
		if len(s.cache) >= cacheMax {
			s.cache = map[string]check.Report{}
		}
	}
	s.cache[host] = rep
}

// logCheck writes one line per fresh check. It records the name checked and
// the outcome, never the client's address: the two are not joined anywhere.
// The handshake counts feed the probe-error alarm (a CloudWatch metric
// filter on these fields).
func (s *Server) logCheck(rep check.Report) {
	var errs, netErrs int
	kinds := map[string]int{}
	for _, h := range rep.Results {
		if h.ErrKind == "" {
			continue
		}
		errs++
		kinds[h.ErrKind]++
		switch h.ErrKind {
		case "timeout", "refused", "reset", "other":
			netErrs++
		}
	}
	s.Log.Info("check", "host", rep.Host, "verdict", rep.Verdict, "pq", rep.PQ, "ms", rep.DurationMS,
		"handshakes", len(rep.Results), "handshake_errors", errs, "handshake_network_errors", netErrs,
		"error_kinds", kinds, "chains", len(rep.Chains), "problem", rep.Problem)
}

func (s *Server) tooMany(w http.ResponseWriter, r *http.Request, wait time.Duration, msg string) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	s.renderError(w, r, http.StatusTooManyRequests, msg)
}

func isAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if isAPI(r) {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	s.Web.Render(w, s.Log, code, "home", PageData{Message: msg, Input: r.URL.Query().Get("host")})
}

func (s *Server) renderReport(w http.ResponseWriter, r *http.Request, rep *check.Report, cached bool) {
	if isAPI(r) {
		writeJSON(w, http.StatusOK, rep)
		return
	}
	s.Web.Render(w, s.Log, http.StatusOK, "result", PageData{Report: rep, Cached: cached, Input: rep.Host})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
