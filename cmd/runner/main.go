// Command runner is the customer-side runner (see internal/runner).
//
//	runner enrol [-if-needed] -control URL -ca ca.pem -token-file F -state DIR
//	runner run   -config runner.json
//
// It never listens on a port.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/runner"
)

// version is set at build time (-ldflags "-X main.version=1.5.0").
var version = "dev"

type Config struct {
	Control string       `json:"control"`
	CAFile  string       `json:"ca_file"`
	State   string       `json:"state_dir"`
	Allow   runner.Allow `json:"allow"`
}

func roots(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	return p, nil
}

func resolve(host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
	return ips, err
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: runner enrol|run ...")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	switch os.Args[1] {
	case "enrol":
		fs := flag.NewFlagSet("enrol", flag.ExitOnError)
		control := fs.String("control", "", "control-plane URL")
		ca := fs.String("ca", "", "runner CA certificate (PEM)")
		tok := fs.String("token-file", "", "file holding the one-time enrolment token")
		state := fs.String("state", "", "directory for the runner's key and certificate")
		ifNeeded := fs.Bool("if-needed", false, "do nothing if the state directory already holds an identity")
		fs.Parse(os.Args[2:])
		if _, err := os.Stat(*state + "/runner.crt"); *ifNeeded && err == nil {
			log.Info("already enrolled")
			return
		}
		pool, err := roots(*ca)
		if err != nil {
			log.Error("ca", "err", err)
			os.Exit(1)
		}
		t, err := os.ReadFile(*tok)
		if err != nil {
			log.Error("token", "err", err)
			os.Exit(1)
		}
		cfg, err := runner.Enrol(ctx, *control, strings.TrimSpace(string(t)), pool)
		if err == nil {
			err = runner.SaveIdentity(*state, cfg)
		}
		if err != nil {
			log.Error("enrol", "err", err)
			os.Exit(1)
		}
		log.Info("enrolled", "subject", cfg.Certificates[0].Leaf.Subject.String())
	case "version":
		fmt.Println(version)
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		path := fs.String("config", "/etc/autopilot-runner/runner.json", "configuration")
		fs.Parse(os.Args[2:])
		b, err := os.ReadFile(*path)
		var c Config
		if err == nil {
			err = json.Unmarshal(b, &c)
		}
		if err != nil {
			log.Error("config", "err", err)
			os.Exit(2)
		}
		pool, err := roots(c.CAFile)
		if err != nil {
			log.Error("ca", "err", err)
			os.Exit(1)
		}
		tlsCfg, err := runner.LoadIdentity(c.State, pool)
		if err != nil {
			log.Error("identity: enrol first", "err", err)
			os.Exit(1)
		}
		r := &runner.Runner{Control: c.Control, Allow: c.Allow, TLS: tlsCfg, Resolve: resolve, Dialer: &net.Dialer{Timeout: 5 * time.Second}}
		backoff := time.Second
		greeted := false
		for ctx.Err() == nil {
			if !greeted {
				// Tell the control plane what this runner may do; the list is
				// still checked here before every job.
				if err := r.SayHello(ctx, version); err != nil {
					log.Warn("hello", "err", err)
				} else {
					greeted = true
					log.Info("started", "version", version, "probe", c.Allow.Probe, "logs", c.Allow.Logs)
				}
			}
			if runner.NeedsRenewal(r.TLS, time.Now()) {
				if next, err := runner.Renew(ctx, c.Control, r.TLS); err != nil {
					log.Warn("renew", "err", err)
				} else if err := runner.SaveIdentity(c.State, next); err != nil {
					log.Error("save renewed identity", "err", err)
				} else {
					r.SetTLS(next)
					log.Info("renewed", "not_after", next.Certificates[0].Leaf.NotAfter)
				}
			}
			if _, err := r.Once(ctx); err != nil {
				log.Warn("poll", "err", err, "retry_in", backoff)
				select {
				case <-ctx.Done():
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, 5*time.Minute)
				continue
			}
			backoff = time.Second
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: runner enrol|run ...")
		os.Exit(2)
	}
}
