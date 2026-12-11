// Package alertsvc is the alerts service's work: re-check every watched
// name through the self-check's internal API once an hour, store the
// results, write due alerts to the outbox, send the outbox through SES, and
// purge old personal data. It is the only part of the system allowed to
// send e-mail. Several copies may run at once (a deploy overlaps two): the
// re-check queue gives each name to one of them, the alert ledger makes a
// duplicate alert impossible, and the outbox gives each message to one
// sender.
package alertsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/pgstore"
)

type Service struct {
	DB       *pgstore.DB
	Mail     alerts.Mailer // SES
	Links    alerts.Links
	Prober   string // http://selfcheck.<namespace>:9090, the self-check's internal API
	HTTP     *http.Client
	Deadline time.Time
	Margin   int // days before the deadline that reminders count down to (7)
	Log      *slog.Logger

	Every         time.Duration // how often each name is re-checked (1h)
	Batch         int           // names claimed per cycle (200)
	Parallel      int           // re-checks in flight (4)
	MailPerSecond float64       // SES sending rate kept under the account's quota (10)
}

// CycleResult counts one cycle's work.
type CycleResult struct {
	Checked, Failed, Sent int
	Purged                pgstore.Purged
}

// Cycle re-checks the names that are due, then writes the alerts now due
// to the outbox, then purges.
func (s *Service) Cycle(ctx context.Context, now time.Time) (CycleResult, error) {
	var res CycleResult
	if err := s.DB.Enqueue(ctx, now); err != nil {
		return res, err
	}
	hosts, err := s.DB.Claim(ctx, now, s.Batch, s.Every)
	if err != nil {
		return res, err
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(s.Parallel, 1))
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer func() { <-sem; wg.Done() }()
			err := s.recheck(ctx, h)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				res.Failed++
				s.Log.Warn("recheck", "host", h, "err", err.Error())
				// Try again in a few minutes rather than in an hour.
				if err := s.DB.Requeue(ctx, h, now.Add(5*time.Minute)); err != nil {
					s.Log.Warn("requeue", "host", h, "err", err.Error())
				}
				return
			}
			res.Checked++
		}(h)
	}
	wg.Wait()
	// Alerts go to the outbox, not straight to SES, so a refusal or an
	// outage is retried by the sender.
	sent, err := alerts.Run(ctx, s.DB, s.DB.Outbox(), s.Links, now)
	res.Sent = sent
	if err != nil {
		return res, err
	}
	res.Purged, err = s.DB.Purge(ctx, now)
	return res, err
}

func (s *Service) recheck(ctx context.Context, host string) error {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, "GET", s.Prober+"/internal/v1/check?host="+url.QueryEscape(host), nil)
	if err != nil {
		return err
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("internal API: HTTP %d", resp.StatusCode)
	}
	var rep check.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		return err
	}
	if rep.Host != host {
		return fmt.Errorf("internal API answered for %q", rep.Host)
	}
	return s.DB.SaveResult(ctx, rep, alerts.DueBy(rep.Verdict, s.Deadline, s.Margin))
}

// Drain sends one batch from the outbox, at most MailPerSecond.
func (s *Service) Drain(ctx context.Context) (pgstore.DrainResult, error) {
	gap := time.Duration(float64(time.Second) / max(s.MailPerSecond, 0.1))
	var last time.Time
	send := func(ctx context.Context, m alerts.Message) error {
		if wait := gap - time.Since(last); wait > 0 {
			time.Sleep(wait)
		}
		last = time.Now()
		return s.Mail.Send(ctx, m)
	}
	return s.DB.Outbox().Drain(ctx, send, 50)
}

// Run drains the outbox every drainEvery and runs a cycle every cycleEvery
// until ctx ends. It logs one line per cycle; the alarm on the absence of
// that line is how a stuck service is noticed.
func (s *Service) Run(ctx context.Context, cycleEvery, drainEvery time.Duration) {
	drain := time.NewTicker(drainEvery)
	defer drain.Stop()
	cycle := time.NewTimer(0)
	defer cycle.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-drain.C:
			r, err := s.Drain(ctx)
			if r.Sent+r.Retried+len(r.Dropped) > 0 || err != nil {
				s.Log.Info("outbox", "sent", r.Sent, "retried", r.Retried, "dropped", len(r.Dropped), "dropped_ids", r.Dropped, "errors", r.Errors, "err", errText(err))
			}
		case <-cycle.C:
			r, err := s.Cycle(ctx, time.Now())
			s.Log.Info("alerts cycle", "checked", r.Checked, "failed", r.Failed, "sent", r.Sent,
				"purged_watches", r.Purged.Watches, "purged_results", r.Purged.Results, "err", errText(err))
			cycle.Reset(cycleEvery)
		}
	}
}

func errText(err error) string {
	if err == nil || errors.Is(err, context.Canceled) {
		return ""
	}
	return err.Error()
}
