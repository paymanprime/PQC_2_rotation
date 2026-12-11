// Command app is the Stage 2 service. "app web" serves GitHub webhooks and
// the board; it holds database credentials and no AWS role. "app worker"
// runs jobs; its task role may sign with the GitHub App key in KMS, assume
// customer roles, start scan tasks and use the scan bucket.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"database/sql"

	_ "github.com/lib/pq"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/awssig"
	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/chain/chromeroots"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
	"github.com/paymanprime/rotation_pqc/internal/platform"
	"github.com/paymanprime/rotation_pqc/internal/selfcheck"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/sweep"
)

// Config is read from the environment; secrets arrive there from Secrets
// Manager through the task definition, never from files in the image.
type Config struct {
	Mode           string
	DatabaseURL    string
	BaseURL        string
	SessionKey     string
	WebhookSecrets []string // current first; the previous one during rotation
	OAuthID        string
	OAuthSecret    string
	AppID          string
	KMSKey         string
	Region         string
	Scanner        string
	Cluster        string
	TaskDefinition string
	Subnets        []string
	SecurityGroups []string
	Bucket         string
	APIVersion     string // GITHUB_API_VERSION; ghapp.DefaultAPIVersion when empty
	Probe          bool   // PROBE_AFTER_MERGE: re-check endpoints after merge (default on)
	RunnerCAKey    string // RUNNER_CA_KMS_KEY: the runner CA's key (ML_DSA_65, or ECC_NIST_P384)
	RunnerDomain   string // RUNNER_DOMAIN: the name runners connect to
	RunnerListen   string // RUNNER_LISTEN: ":8443"
	RunnerURL      string // RUNNER_URL: shown on the board, https://runner.example.com
}

func list(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func Load(mode string, get func(string) string) (Config, error) {
	c := Config{Mode: mode, DatabaseURL: get("DATABASE_URL"), BaseURL: get("BASE_URL"), SessionKey: get("SESSION_KEY"),
		WebhookSecrets: list(get("WEBHOOK_SECRETS")), OAuthID: get("GITHUB_CLIENT_ID"), OAuthSecret: get("GITHUB_CLIENT_SECRET"),
		AppID: get("GITHUB_APP_ID"), KMSKey: get("GITHUB_APP_KMS_KEY"), Region: get("AWS_REGION"), Scanner: get("SCANNER_ROLE_ARN"),
		Cluster: get("SCAN_CLUSTER"), TaskDefinition: get("SCAN_TASK_DEFINITION"), Subnets: list(get("SCAN_SUBNETS")),
		SecurityGroups: list(get("SCAN_SECURITY_GROUPS")), Bucket: get("SCAN_BUCKET"), APIVersion: get("GITHUB_API_VERSION"),
		Probe:       get("PROBE_AFTER_MERGE") != "0" && get("PROBE_AFTER_MERGE") != "false",
		RunnerCAKey: get("RUNNER_CA_KMS_KEY"), RunnerDomain: get("RUNNER_DOMAIN"), RunnerListen: get("RUNNER_LISTEN"), RunnerURL: get("RUNNER_URL")}
	if c.RunnerListen == "" {
		c.RunnerListen = ":8443"
	}
	if c.APIVersion != "" && !apiVersion.MatchString(c.APIVersion) {
		return c, fmt.Errorf("GITHUB_API_VERSION %q is not a date like 2026-03-10", c.APIVersion)
	}
	need := map[string]string{"DATABASE_URL": c.DatabaseURL}
	switch mode {
	case "web":
		need["BASE_URL"], need["GITHUB_CLIENT_ID"], need["GITHUB_CLIENT_SECRET"] = c.BaseURL, c.OAuthID, c.OAuthSecret
		need["SCANNER_ROLE_ARN"] = c.Scanner
		if len(c.SessionKey) < 32 {
			return c, errors.New("SESSION_KEY must be at least 32 bytes")
		}
		if len(c.WebhookSecrets) == 0 || len(c.WebhookSecrets) > 2 {
			return c, errors.New("WEBHOOK_SECRETS must hold one or two secrets")
		}
	case "worker":
		need["GITHUB_APP_ID"], need["GITHUB_APP_KMS_KEY"], need["AWS_REGION"] = c.AppID, c.KMSKey, c.Region
		need["SCAN_CLUSTER"], need["SCAN_TASK_DEFINITION"], need["SCAN_BUCKET"] = c.Cluster, c.TaskDefinition, c.Bucket
		if len(c.Subnets) == 0 || len(c.SecurityGroups) == 0 {
			return c, errors.New("SCAN_SUBNETS and SCAN_SECURITY_GROUPS are required")
		}
	case "runner-control":
		// The runner endpoint: database and the CA key, nothing of GitHub's.
		need["AWS_REGION"], need["RUNNER_CA_KMS_KEY"], need["RUNNER_DOMAIN"] = c.Region, c.RunnerCAKey, c.RunnerDomain
	default:
		return c, fmt.Errorf("unknown mode %q: use web, worker or runner-control", mode)
	}
	for k, v := range need {
		if v == "" {
			return c, fmt.Errorf("%s is required in %s mode", k, mode)
		}
	}
	return c, nil
}

var apiVersion = regexp.MustCompile(`^20[0-9]{2}-[01][0-9]-[0-3][0-9]$`)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	mode := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	c, err := Load(mode, os.Getenv)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	db, err := sql.Open("postgres", c.DatabaseURL)
	if err != nil {
		log.Error("database", "err", err)
		os.Exit(1)
	}
	db.SetMaxOpenConns(10)
	db.SetConnMaxLifetime(30 * time.Minute)
	labs, err := labruns.Embedded()
	if err != nil {
		log.Error("lab runs", "err", err)
		os.Exit(1)
	}
	p := &platform.Platform{DB: &store.DB{SQL: db}, Log: log, Margin: 7 * 24 * time.Hour, Archive: 256 << 20, Scanner: c.Scanner, Labs: labs}
	if mode == "web" {
		b := &platform.Board{P: p, Key: []byte(c.SessionKey), BaseURL: c.BaseURL, Lifetime: 8 * time.Hour, RunnerURL: c.RunnerURL,
			OAuth: ghapp.OAuth{ClientID: c.OAuthID, ClientSecret: c.OAuthSecret, WebBase: "https://github.com", APIBase: "https://api.github.com",
				APIVersion: c.APIVersion, HTTP: &http.Client{Timeout: 10 * time.Second}}}
		var secrets [][]byte
		for _, s := range c.WebhookSecrets {
			secrets = append(secrets, []byte(s))
		}
		srv := &http.Server{Addr: ":8080", Handler: b.Routes(secrets), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		go func() {
			<-ctx.Done()
			sctx, c := context.WithTimeout(context.Background(), 20*time.Second)
			defer c()
			srv.Shutdown(sctx)
		}()
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server", "err", err)
			os.Exit(1)
		}
		return
	}
	creds, err := awssig.FromEnvironment(os.Getenv)
	if err != nil {
		log.Error("credentials", "err", err)
		os.Exit(1)
	}
	hc := &http.Client{Timeout: 60 * time.Second}
	aws := &awsconn.Client{Provider: creds.Get, HTTP: hc, Endpoint: awsconn.DefaultEndpoint}
	if mode == "runner-control" {
		if err := runnerControl(ctx, c, p.DB, aws, log); err != nil {
			log.Error("runner control", "err", err)
			os.Exit(1)
		}
		return
	}
	p.AWS = aws
	p.Broker = &ghapp.Broker{AppID: c.AppID, Signer: awsconn.KMSSigner{C: aws, Region: c.Region, KeyID: c.KMSKey},
		Base: "https://api.github.com", APIVersion: c.APIVersion, HTTP: &http.Client{Timeout: 60 * time.Second}}
	if c.Probe {
		// The Stage 1 checker: public addresses only, port 443, a per-address budget.
		roots, err := chain.LoadChrome(chromeroots.Certs, chromeroots.Textproto)
		if err != nil {
			log.Error("root store", "err", err)
			os.Exit(1)
		}
		p.Prober = sweep.NewChecker(roots, selfcheck.DefaultDeadline, false, netip.Prefix{})
	}
	p.Sandbox = &platform.Fargate{AWS: aws, Region: c.Region, Cluster: c.Cluster, TaskDefinition: c.TaskDefinition, Container: "scan",
		Subnets: c.Subnets, SecurityGroups: c.SecurityGroups, Bucket: c.Bucket, HTTP: hc, Poll: 3 * time.Second, Timeout: 12 * time.Minute}
	p.Blobs = &platform.S3Blobs{AWS: aws, Region: c.Region, Bucket: c.Bucket, HTTP: hc}
	kinds := platform.Kinds
	log.Info("worker started", "kinds", kinds)
	for ctx.Err() == nil {
		ran, err := p.RunOnce(ctx, kinds)
		if err != nil {
			log.Warn("job", "err", err)
		}
		if !ran {
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}
}
