// Command app is the platform service. "app web" serves GitHub webhooks and
// the board; it holds database credentials and no AWS role. "app worker"
// runs jobs; its task role may sign with the GitHub App key in KMS, assume
// customer roles, start scan tasks, use the scan bucket and, from Stage 4,
// sign evidence heads and write exports. "app worker -once evidence-sign"
// is the scheduler's daily run: it signs every tenant's head and exits.
package main

import (
	"context"
	"crypto/mldsa"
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
	"github.com/paymanprime/rotation_pqc/internal/planner"
	"github.com/paymanprime/rotation_pqc/internal/platform"
	"github.com/paymanprime/rotation_pqc/internal/region"
	"github.com/paymanprime/rotation_pqc/internal/s3obj"
	"github.com/paymanprime/rotation_pqc/internal/seal"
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
	// Stage 4, all optional so that the worker image can roll out before
	// the infrastructure that uses them (report Section 11.3).
	EvidenceBucket   string // EVIDENCE_BUCKET: exports, under Object Lock
	EvidenceP384Key  string // EVIDENCE_P384_KEY: KMS ECC_NIST_P384 key for heads
	EvidenceMLDSAKey string // EVIDENCE_MLDSA_KEY: KMS ML_DSA_65 key for heads
	ModelA, ModelB   string // MODEL_PROVIDER_A/B: anthropic:MODEL or openai:MODEL[@https://host]
	ModelAKey        string // MODEL_PROVIDER_A_KEY, from Secrets Manager
	ModelBKey        string // MODEL_PROVIDER_B_KEY
	Once             string // "worker -once evidence-sign": run one kind of work and exit
	// Stage 5, optional: without DATA_KEYS, GitLab and single sign-on are
	// off; without PEER_HOSTS there is one region.
	DataKeys     string // DATA_KEYS: id:base64,... AES-256 keys; the first seals, all open
	Region5      string // AUTOPILOT_REGION: us, eu or (Stage 6) a dedicated cell ded-NAME (default us)
	PeerHosts    string // PEER_HOSTS: us=https://app.example.com,eu=https://eu.app.example.com
	DirectoryKey string // DIRECTORY_KEY: shared by the regions' internal directory endpoint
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
		RunnerCAKey: get("RUNNER_CA_KMS_KEY"), RunnerDomain: get("RUNNER_DOMAIN"), RunnerListen: get("RUNNER_LISTEN"), RunnerURL: get("RUNNER_URL"),
		EvidenceBucket: get("EVIDENCE_BUCKET"), EvidenceP384Key: get("EVIDENCE_P384_KEY"), EvidenceMLDSAKey: get("EVIDENCE_MLDSA_KEY"),
		ModelA: get("MODEL_PROVIDER_A"), ModelB: get("MODEL_PROVIDER_B"), ModelAKey: get("MODEL_PROVIDER_A_KEY"), ModelBKey: get("MODEL_PROVIDER_B_KEY"),
		DataKeys: get("DATA_KEYS"), Region5: get("AUTOPILOT_REGION"), PeerHosts: get("PEER_HOSTS"), DirectoryKey: get("DIRECTORY_KEY")}
	if c.Region5 == "" {
		c.Region5 = "us"
	}
	if err := c.checkStage5(); err != nil {
		return c, err
	}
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
		if (c.EvidenceP384Key == "") != (c.EvidenceMLDSAKey == "") {
			return c, errors.New("EVIDENCE_P384_KEY and EVIDENCE_MLDSA_KEY go together: a head is signed with both or not at all")
		}
		for _, m := range [][2]string{{c.ModelA, c.ModelAKey}, {c.ModelB, c.ModelBKey}} {
			if m[0] != "" && m[1] == "" {
				return c, fmt.Errorf("model provider %q has no key", m[0])
			}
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
	if err == nil {
		c.Once, err = onceArg(mode, os.Args[2:])
	}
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
	if err := stage5(p, c, log); err != nil {
		log.Error("stage 5 configuration", "err", err)
		os.Exit(2)
	}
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
	// Stage 6: tenants with their own KMS key have their kept objects
	// sealed under it; audit exports go to customers' buckets.
	p.Keyring = p.NewKeyring(platform.AWSKMS{C: aws})
	p.Blobs = &platform.CMKBlobs{Inner: p.Blobs, P: p}
	p.Buckets = platform.S3CustomerBuckets{Creds: creds, HTTP: hc}
	if err := stage4(ctx, p, c, aws, creds, hc, log); err != nil {
		log.Error("stage 4 configuration", "err", err)
		os.Exit(1)
	}
	if c.Once == "evidence-sign" {
		// The scheduler's daily run: sign every tenant's head, then exit.
		signed, failed, err := p.SignDay(ctx, time.Now())
		log.Info("evidence heads signed", "signed", signed, "failed", failed, "err", err)
		if err != nil || failed > 0 {
			os.Exit(1)
		}
		return
	}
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

// onceArg reads "-once KIND" after the worker mode.
func onceArg(mode string, args []string) (string, error) {
	switch {
	case len(args) == 0:
		return "", nil
	case mode == "worker" && len(args) == 2 && args[0] == "-once" && args[1] == "evidence-sign":
		return args[1], nil
	}
	return "", fmt.Errorf("unexpected arguments %q: the worker takes -once evidence-sign", strings.Join(args, " "))
}

// stage4 wires the evidence keys and bucket and the model providers, where
// configured.
func stage4(ctx context.Context, p *platform.Platform, c Config, aws *awsconn.Client, creds awssig.Provider, hc *http.Client, log *slog.Logger) error {
	if c.EvidenceP384Key != "" {
		ec, err := awsconn.KMSCASigner(ctx, aws, c.Region, c.EvidenceP384Key)
		if err != nil {
			return fmt.Errorf("EVIDENCE_P384_KEY: %w", err)
		}
		ml, err := awsconn.KMSCASigner(ctx, aws, c.Region, c.EvidenceMLDSAKey)
		if err != nil {
			return fmt.Errorf("EVIDENCE_MLDSA_KEY: %w", err)
		}
		ecs, ok1 := ec.(awsconn.KMSECDSA)
		mls, ok2 := ml.(awsconn.KMSMLDSA)
		if !ok1 || !ok2 || mls.Pub.Parameters() != mldsa.MLDSA65() {
			return errors.New("EVIDENCE_P384_KEY must be ECC_NIST_P384 and EVIDENCE_MLDSA_KEY ML_DSA_65")
		}
		p.Heads = &platform.HeadSigner{P384: ecs, MLDSA: mls, MLDSAPub: mls.Pub, P384Key: c.EvidenceP384Key, MLDSAKey: c.EvidenceMLDSAKey}
	} else {
		log.Warn("no evidence keys: heads are not signed until EVIDENCE_P384_KEY and EVIDENCE_MLDSA_KEY are set")
	}
	if c.EvidenceBucket != "" {
		p.Exports = platform.LockedBucket{S3: &s3obj.Client{Creds: creds, Region: c.Region, HTTP: hc}, Bucket: c.EvidenceBucket}
	}
	g := &platform.Gateways{}
	mc := &http.Client{Timeout: 90 * time.Second}
	for _, m := range []struct{ label, spec, key string }{{"provider-a", c.ModelA, c.ModelAKey}, {"provider-b", c.ModelB, c.ModelBKey}} {
		if m.spec == "" {
			continue
		}
		pr, err := planner.ParseProvider(m.label, m.spec, m.key, mc)
		if err != nil {
			return err
		}
		g.Providers = append(g.Providers, pr)
	}
	if len(g.Providers) > 0 {
		p.Planner = g
	}
	return nil
}

// checkStage5 validates the Stage 5 settings; all are optional.
func (c Config) checkStage5() error {
	if !region.Valid(c.Region5) {
		return fmt.Errorf("AUTOPILOT_REGION %q: want us, eu or a dedicated cell ded-NAME", c.Region5)
	}
	if c.DataKeys != "" {
		if _, err := seal.Parse(c.DataKeys); err != nil {
			return fmt.Errorf("DATA_KEYS: %w", err)
		}
	}
	hosts, err := peerHosts(c.PeerHosts)
	if err != nil {
		return err
	}
	if len(hosts) > 0 {
		if _, ok := hosts[region.Region(c.Region5)]; !ok {
			return fmt.Errorf("PEER_HOSTS does not name this region (%s)", c.Region5)
		}
	}
	if len(hosts) > 1 && len(c.DirectoryKey) < 32 {
		return errors.New("DIRECTORY_KEY must be at least 32 bytes when PEER_HOSTS names more than one region")
	}
	return nil
}

// peerHosts reads "us=https://app.example.com,eu=https://eu.app.example.com".
func peerHosts(s string) (map[region.Region]string, error) {
	out := map[region.Region]string{}
	for _, kv := range list(s) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !region.Valid(k) || !strings.HasPrefix(v, "https://") || strings.HasSuffix(v, "/") {
			return nil, fmt.Errorf("PEER_HOSTS entry %q: want us=https://host, eu=https://host or ded-NAME=https://host", kv)
		}
		out[region.Region(k)] = v
	}
	return out, nil
}

// stage5 wires data keys, the region and its peers.
func stage5(p *platform.Platform, c Config, log *slog.Logger) error {
	if c.DataKeys != "" {
		keys, err := seal.Parse(c.DataKeys)
		if err != nil {
			return err
		}
		p.Seal = keys
	} else {
		log.Warn("no DATA_KEYS: GitLab connections and single sign-on are off")
	}
	p.BaseURL = c.BaseURL
	hosts, err := peerHosts(c.PeerHosts)
	if err != nil {
		return err
	}
	p.Region = region.Deployment{Here: region.Region(c.Region5), Hosts: hosts}
	if len(hosts) > 1 {
		p.Peers = &platform.Peers{Key: []byte(c.DirectoryKey), Here: p.Region.Here, Hosts: hosts, Client: &http.Client{Timeout: 10 * time.Second}}
	}
	return nil
}
