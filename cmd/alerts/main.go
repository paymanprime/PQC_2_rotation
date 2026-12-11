// Command alerts is the alerts service (Stage 1): one task that re-checks
// watched names through the self-check's internal API, sends the alerts
// that are due and the confirmations the self-check queued, and purges old
// personal data. Its task role may send e-mail through SES, from one
// address only, and do nothing else.
//
// Environment: DATABASE_URL, PROBER_URL (http://host:9090), BASE_URL,
// LINK_KEY, MAIL_FROM, SES_CONFIG_SET; optional AWS_REGION (us-east-1),
// DEADLINE (RFC 3339, default 2027-03-15T00:00:00Z), MAIL_PER_SECOND (10).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	_ "github.com/lib/pq"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/alertsvc"
	"github.com/paymanprime/rotation_pqc/internal/awssig"
	"github.com/paymanprime/rotation_pqc/internal/pgstore"
	"github.com/paymanprime/rotation_pqc/internal/selfcheck"
	"github.com/paymanprime/rotation_pqc/internal/sesmail"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	svc, err := build(os.Getenv, log)
	if err != nil {
		log.Error("exit", "err", err.Error())
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("alerts service", "prober", svc.Prober, "deadline", svc.Deadline.Format(time.RFC3339), "remind_by",
		svc.Deadline.AddDate(0, 0, -svc.Margin).Format("2006-01-02"))
	svc.Run(ctx, 5*time.Minute, 10*time.Second)
	log.Info("stopped")
}

// build reads the configuration and reports every problem at once.
func build(getenv func(string) string, log *slog.Logger) (*alertsvc.Service, error) {
	var errs []error
	need := func(name string) string {
		v := getenv(name)
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
		return v
	}
	dsn := need("DATABASE_URL")
	prober := need("PROBER_URL")
	if u, err := url.Parse(prober); prober != "" && (err != nil || u.Scheme != "http" || u.Host == "") {
		errs = append(errs, fmt.Errorf("PROBER_URL=%q: want http://host:port", prober))
	}
	base := need("BASE_URL")
	key := []byte(need("LINK_KEY"))
	if len(key) > 0 && len(key) < 32 {
		errs = append(errs, errors.New("LINK_KEY: want at least 32 characters"))
	}
	from := need("MAIL_FROM")
	if a, err := mail.ParseAddress(from); from != "" && (err != nil || a.Name != "") {
		errs = append(errs, fmt.Errorf("MAIL_FROM=%q: want a bare address", from))
	}
	configSet := need("SES_CONFIG_SET")
	region := getenv("AWS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	deadline := selfcheck.DefaultDeadline
	if v := getenv("DEADLINE"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			errs = append(errs, fmt.Errorf("DEADLINE=%q: want RFC 3339", v))
		}
		deadline = t.UTC()
	}
	rate := 10.0
	if v := getenv("MAIL_PER_SECOND"); v != "" {
		r, err := strconv.ParseFloat(v, 64)
		if err != nil || r <= 0 || r > 1000 {
			errs = append(errs, fmt.Errorf("MAIL_PER_SECOND=%q: want a number from 0 to 1000", v))
		}
		rate = r
	}
	creds, err := awssig.FromEnvironment(getenv)
	if err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	db, err := pgstore.Open(dsn)
	if err != nil {
		return nil, err
	}
	return &alertsvc.Service{
		DB: db, Links: alerts.Links{Key: key, BaseURL: base}, Prober: prober,
		Mail:     sesmail.Mailer{Creds: creds, Region: region, From: from, ConfigSet: configSet},
		HTTP:     &http.Client{Timeout: 30 * time.Second},
		Deadline: deadline, Margin: selfcheck.RemindMargin, Log: log,
		Every: time.Hour, Batch: 200, Parallel: 4, MailPerSecond: rate,
	}, nil
}
