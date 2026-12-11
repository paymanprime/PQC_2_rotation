package main

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/platform"
	"github.com/paymanprime/rotation_pqc/internal/runner"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// runnerControl serves the runner endpoint. TLS ends here, behind a
// network load balancer that passes TCP through: the endpoint presents an
// ML-DSA-65 certificate from the runner CA, whose key is in KMS, and
// requires runners' certificates from the same CA.
func runnerControl(ctx context.Context, c Config, db *store.DB, aws *awsconn.Client, log *slog.Logger) error {
	signer, err := awsconn.KMSCASigner(ctx, aws, c.Region, c.RunnerCAKey)
	if err != nil {
		return err
	}
	ca, err := platform.RunnerCA(ctx, db, signer, c.RunnerCAKey, time.Now())
	if err != nil {
		return err
	}
	ctl := &runner.Control{CA: ca, CAKey: signer, Store: platform.RunnerStore{DB: db}, Lifetime: 30 * 24 * time.Hour,
		Poll: 2 * time.Second, Log: log}
	certs := &serverCerts{ctl: ctl, names: []string{c.RunnerDomain}}
	if _, err := certs.get(nil); err != nil {
		return err
	}
	tlsCfg := ctl.ServerTLS(tls.Certificate{})
	tlsCfg.Certificates = nil
	tlsCfg.GetCertificate = certs.get
	mux := http.NewServeMux()
	mux.Handle("/runner/", ctl.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	srv := &http.Server{Addr: c.RunnerListen, Handler: mux, TLSConfig: tlsCfg, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 35*time.Second) // a long poll is at most 30 s
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Info("runner control listening", "addr", c.RunnerListen, "ca", ca.Subject.CommonName, "ca_signature", ca.SignatureAlgorithm.String())
	if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// serverCerts keeps the endpoint's own certificate: a fresh ML-DSA-65 key
// and a 30-day certificate from the CA, replaced when a third of it is left.
type serverCerts struct {
	ctl   *runner.Control
	names []string
	mu    sync.Mutex
	cur   *tls.Certificate
}

func (s *serverCerts) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil && time.Until(s.cur.Leaf.NotAfter) > 10*24*time.Hour {
		return s.cur, nil
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	cert, err := s.ctl.ServerCertificate(key, s.names, 30*24*time.Hour)
	if err != nil {
		if s.cur != nil { // KMS unavailable: keep serving the current one
			return s.cur, nil
		}
		return nil, err
	}
	s.cur = &cert
	return s.cur, nil
}
