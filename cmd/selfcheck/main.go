// Command selfcheck serves the public Stage 0 self-check: a page and a JSON
// endpoint that say whether a site's certificate chain survives Chrome's
// distrust of P-256 CA keys, and whether it negotiates post-quantum key
// exchange.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/chain/chromeroots"
	"github.com/paymanprime/rotation_pqc/internal/chain/known"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/limit"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("exit", "err", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	store, err := chain.LoadChrome(chromeroots.Certs, chromeroots.Textproto)
	if err != nil {
		return err
	}
	if cfg.UseKnownIntermediates {
		certs, err := chain.ParseCertificatesPEM(known.PEM)
		if err != nil {
			return err
		}
		store.AddKnown(certs, time.Now())
	}

	policy := guard.Policy{Port: 443, Check: guard.Check}
	checker := &check.Checker{
		Resolver: net.DefaultResolver, AddrCheck: guard.Check, Port: 443, Store: store,
		Dialer: policy.Dialer(3 * time.Second), Offers: probe.DefaultOffers,
		PerFamily: 2, Parallel: 6, DNSTimeout: 2 * time.Second, HandshakeTimeout: 4 * time.Second,
		Now: time.Now, Deadline: cfg.Deadline,
		PerTarget: limit.New(float64(cfg.TargetPerMin), float64(cfg.TargetBurst), 100000),
	}
	web, err := NewWeb(Site{
		Name: cfg.SiteName, Deadline: cfg.Deadline, EgressIP: cfg.EgressIP, EgressName: cfg.EgressName,
		AbuseEmail: cfg.AbuseEmail, CacheTTL: cfg.CacheTTL,
		RootStore: store.Name + " version " + strconv.Itoa(store.Version),
	})
	if err != nil {
		return err
	}
	s := &Server{
		Checker:   checker,
		PerClient: limit.New(float64(cfg.ClientPerMin), float64(cfg.ClientBurst), 100000),
		PerHost:   limit.New(float64(cfg.HostPerMin), float64(cfg.HostBurst), 100000),
		Inflight:  make(chan struct{}, cfg.MaxInflight),
		CheckTime: cfg.CheckTTL, CacheTTL: cfg.CacheTTL,
		TrustXFF: cfg.TrustXFF, OptOut: cfg.OptOut, Log: log, Web: web,
	}
	srv := &http.Server{
		Addr: cfg.Addr, Handler: s.Routes(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("listening", "addr", cfg.Addr, "revision", revision(),
		"root_store_version", store.Version, "anchors", len(store.Anchors), "known_intermediates", store.Known,
		"deadline", cfg.Deadline.Format(time.RFC3339), "opt_outs", len(cfg.OptOut), "cache_ttl", cfg.CacheTTL.String())

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	// ECS sends SIGTERM after the load balancer has stopped routing new
	// requests to this task; let checks in progress finish.
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// buildRevision is set at image build time with
// -ldflags "-X main.buildRevision=<commit>"; the image is built without the
// .git directory, so VCS stamping is not available there.
var buildRevision string

// revision is the commit the binary was built from.
func revision() string {
	if buildRevision != "" {
		return buildRevision
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	rev, dirty := "unknown", false
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if dirty {
		rev += "+dirty"
	}
	return rev
}
