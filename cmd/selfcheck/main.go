// Command selfcheck serves the public self-check: a page and a JSON
// endpoint that say whether a site's certificate chain survives Chrome's
// distrust of P-256 CA keys, and whether it negotiates post-quantum key
// exchange. With DATABASE_URL set it also takes alert sign-ups, shares its
// rate limits with the other tasks and reads opt-outs from the database
// (Stage 1); without it, it runs exactly as in Stage 0.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	_ "github.com/lib/pq"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/pgstore"
	"github.com/paymanprime/rotation_pqc/internal/selfcheck"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("exit", "err", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := selfcheck.LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	s, store, err := selfcheck.New(cfg, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.DatabaseURL != "" {
		db, err := pgstore.Open(cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer db.Close()
		// The shared limits work alongside this task's own: a request needs
		// both. If the database is unreachable the shared limit fails open,
		// and the in-process limits still apply.
		s.PerClient = selfcheck.Both{s.PerClient, db.Limiter("client:", float64(cfg.ClientPerMin)/60, float64(cfg.ClientBurst), log)}
		s.PerHost = selfcheck.Both{s.PerHost, db.Limiter("host:", float64(cfg.HostPerMin)/60, float64(cfg.HostBurst), log)}
		s.OptOutDB = &selfcheck.OptOutList{Load: db.OptOuts}
		if err := s.OptOutDB.Reload(ctx); err != nil {
			log.Warn("opt-out list not loaded; using OPT_OUT_DOMAINS only until the next reload", "err", err.Error())
		}
		go s.OptOutDB.Run(ctx, time.Minute, log)
		s.Watch = &selfcheck.Watching{
			Store: db, Mail: db.Outbox(), Links: alerts.Links{Key: cfg.LinkKey, BaseURL: cfg.BaseURL},
			PerEmail: db.StrictLimiter("confirm:", 1.0/(24*3600), 1, log),
			// Fails closed: if the database cannot count, no confirmation is
			// sent, because the outbox write would fail anyway.
			Global: db.StrictLimiter("confirm-all:", float64(cfg.ConfirmPerHour)/3600, float64(cfg.ConfirmPerHour), log),
		}
		s.Web.Site.Alerts = true
	}

	log.Info("listening", "addr", cfg.Addr, "internal", cfg.InternalAddr, "revision", revision(),
		"root_store_version", store.Version, "anchors", len(store.Anchors), "known_intermediates", store.Known,
		"deadline", cfg.Deadline.Format(time.RFC3339), "opt_outs", len(cfg.OptOut), "cache_ttl", cfg.CacheTTL.String(),
		"ipv6", cfg.IPv6, "database", cfg.DatabaseURL != "")
	return s.Serve(ctx, cfg.Addr, cfg.InternalAddr)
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
