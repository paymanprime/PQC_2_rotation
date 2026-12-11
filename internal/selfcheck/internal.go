package selfcheck

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/guard"
)

// InternalRoutes serves the check API on the internal port (9090), which
// the security group opens only to the alerts service. It skips the
// per-client limit (the caller is ours) but keeps the address guard, the
// opt-outs, the per-name limit, the cache and the sharing of concurrent
// checks, because the names it checks still came from visitors.
func (s *Server) InternalRoutes() http.Handler {
	if s.Now == nil {
		s.Now = time.Now
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/v1/check", func(w http.ResponseWriter, r *http.Request) {
		host, err := guard.NormalizeHost(r.URL.Query().Get("host"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if s.optedOut(host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "opted out"})
			return
		}
		rep, _, refused, wait := s.lookup(r.Context(), host)
		if refused != "" {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": refused})
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	return mux
}

// Both allows a request only if every limiter allows it: the in-process
// limit of this task and the shared limit of all tasks. Each limiter is
// asked even if an earlier one refused, so their counts stay comparable.
type Both []Allower

func (b Both) Allow(key string) (bool, time.Duration) {
	ok, wait := true, time.Duration(0)
	for _, a := range b {
		if a == nil {
			continue
		}
		if o, w := a.Allow(key); !o {
			ok = false
			wait = max(wait, w)
		}
	}
	return ok, wait
}

// OptOutList is the opt-out list kept in the database, reloaded on a
// timer. Lookups use the copy in memory, so a check never waits for the
// database; if a reload fails, the last list loaded stays in force.
type OptOutList struct {
	Load func(ctx context.Context) ([]string, error)

	mu      sync.RWMutex
	domains []string
	loaded  time.Time
}

// Covers reports whether host is an opted-out domain or one of its
// subdomains. A nil list covers nothing.
func (l *OptOutList) Covers(host string) bool {
	if l == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return covers(l.domains, host)
}

// Reload replaces the list from the database.
func (l *OptOutList) Reload(ctx context.Context) error {
	ds, err := l.Load(ctx)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.domains, l.loaded = ds, time.Now()
	l.mu.Unlock()
	return nil
}

// Run reloads every interval until ctx ends.
func (l *OptOutList) Run(ctx context.Context, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := l.Reload(rctx); err != nil && !errors.Is(err, context.Canceled) {
				log.Warn("opt-out reload failed; keeping the last list", "err", err.Error())
			}
			cancel()
		}
	}
}

// Serve runs the public routes on public and the internal API on internal
// (empty: not served) until ctx ends, then shuts both down gracefully:
// ECS sends SIGTERM after the load balancer has stopped routing new
// requests to the task, so checks in progress can finish.
func (s *Server) Serve(ctx context.Context, public, internal string) error {
	mk := func(addr string, h http.Handler) *http.Server {
		return &http.Server{
			Addr: addr, Handler: h,
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
			ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelWarn),
		}
	}
	servers := []*http.Server{mk(public, s.Routes())}
	if internal != "" {
		servers = append(servers, mk(internal, s.InternalRoutes()))
	}
	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func(srv *http.Server) { errc <- srv.ListenAndServe() }(srv)
	}
	var err error
	select {
	case err = <-errc:
	case <-ctx.Done():
		s.Log.Info("shutting down")
	}
	sctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for _, srv := range servers {
		if e := srv.Shutdown(sctx); e != nil && !errors.Is(e, http.ErrServerClosed) && err == nil {
			err = e
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
