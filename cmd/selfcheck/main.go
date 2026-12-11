// Command selfcheck serves the public Stage 0 self-check.
package main

import (
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/chain/chromeroots"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/limit"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	store, err := chain.LoadChrome(chromeroots.Certs, chromeroots.Textproto)
	if err != nil {
		log.Error("root store", "err", err)
		os.Exit(1)
	}
	deadline := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	policy := guard.Policy{Port: 443, Check: guard.Check}
	checker := &check.Checker{
		Resolver: net.DefaultResolver, AddrCheck: guard.Check, Port: 443, Store: store,
		Dialer: policy.Dialer(3 * time.Second), Offers: probe.DefaultOffers,
		PerFamily: 2, Parallel: 6, DNSTimeout: 2 * time.Second, HandshakeTimeout: 4 * time.Second,
		Now: time.Now, Deadline: deadline,
		PerTarget: limit.New(60, 30, 100000), // 60 handshakes a minute to any one address
	}
	s := &Server{
		Checker:   checker,
		PerClient: limit.New(10, 5, 100000), // 10 a minute, bursts of 5
		PerHost:   limit.New(2, 2, 100000),  // 2 fresh checks a minute per name
		Inflight:  make(chan struct{}, 64),
		CheckTime: 8 * time.Second, CacheTTL: 5 * time.Minute,
		TrustXFF: os.Getenv("TRUST_XFF") == "1", Log: log, Page: page,
		OptOut: strings.Fields(os.Getenv("OPT_OUT_DOMAINS")),
		cache:  map[string]check.Report{},
	}
	srv := &http.Server{
		Addr: ":8080", Handler: s.Routes(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	log.Info("listening", "addr", srv.Addr, "root_store_version", store.Version, "anchors", len(store.Anchors))
	if err := srv.ListenAndServe(); err != nil {
		log.Error("server", "err", err)
		os.Exit(1)
	}
}
