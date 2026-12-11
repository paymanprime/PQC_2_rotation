package selfcheck

import (
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/chain/chromeroots"
	"github.com/paymanprime/rotation_pqc/internal/chain/known"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/limit"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// New builds the service from its configuration, with in-process limits
// and no database: the Stage 0 service. A caller with a database adds the
// shared limits, the opt-out list and alert sign-up before serving.
func New(cfg Config, log *slog.Logger) (*Server, *chain.Store, error) {
	store, err := chain.LoadChrome(chromeroots.Certs, chromeroots.Textproto)
	if err != nil {
		return nil, nil, err
	}
	if cfg.UseKnownIntermediates {
		certs, err := chain.ParseCertificatesPEM(known.PEM)
		if err != nil {
			return nil, nil, err
		}
		store.AddKnown(certs, time.Now())
	}
	// The service's own IPv6 network is public address space, so the guard
	// is told about it.
	addrCheck := guard.Except(guard.Check, cfg.EgressV6)
	policy := guard.Policy{Port: 443, Check: addrCheck}
	checker := &check.Checker{
		Resolver: net.DefaultResolver, AddrCheck: addrCheck, Port: 443, Store: store,
		Dialer: policy.Dialer(3 * time.Second), Offers: probe.DefaultOffers,
		PerFamily: 2, Parallel: 6, DNSTimeout: 2 * time.Second, HandshakeTimeout: 4 * time.Second,
		Now: time.Now, Deadline: cfg.Deadline, IPv6: cfg.IPv6,
		PerTarget: limit.New(float64(cfg.TargetPerMin), float64(cfg.TargetBurst), 100000),
	}
	web, err := NewWeb(Site{
		Name: cfg.SiteName, Deadline: cfg.Deadline, EgressIPs: cfg.EgressIPs, EgressName: cfg.EgressName,
		EgressV6: cfg.EgressV6, IPv6: cfg.IPv6, AbuseEmail: cfg.AbuseEmail, CacheTTL: cfg.CacheTTL,
		RootStore: store.Name + " version " + strconv.Itoa(store.Version),
	})
	if err != nil {
		return nil, nil, err
	}
	return &Server{
		Checker:   checker,
		PerClient: limit.New(float64(cfg.ClientPerMin), float64(cfg.ClientBurst), 100000),
		PerHost:   limit.New(float64(cfg.HostPerMin), float64(cfg.HostBurst), 100000),
		Inflight:  make(chan struct{}, cfg.MaxInflight),
		CheckTime: cfg.CheckTTL, CacheTTL: cfg.CacheTTL,
		TrustXFF: cfg.TrustXFF, OptOut: cfg.OptOut, Log: log, Web: web, Now: time.Now,
	}, store, nil
}
