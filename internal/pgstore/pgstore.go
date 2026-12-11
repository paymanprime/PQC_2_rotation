// Package pgstore keeps the self-check's and the alerts service's data in
// PostgreSQL: watches, check results, sent alerts, the outbox, shared rate
// limits, opt-outs and the re-check queue. It uses database/sql only; the
// programs register the driver (github.com/lib/pq).
package pgstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/selfcheck"
)

type DB struct {
	SQL *sql.DB
}

// Open connects lazily: a database that is down at start-up does not stop
// the service, whose in-process limits still apply.
func Open(dsn string) (*DB, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, errors.New("database: bad connection string") // the string holds a password
	}
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return &DB{SQL: db}, nil
}

func (d *DB) Close() error { return d.SQL.Close() }

// --- Watches: selfcheck.WatchStore ---

func (d *DB) Create(ctx context.Context, email, host string, now time.Time) (int64, string, error) {
	// A stopped watch asked for again starts over, unconfirmed, with a new
	// creation date for the 7-day purge.
	var id int64
	var inserted, confirmed bool
	err := d.SQL.QueryRowContext(ctx, `
INSERT INTO watches (email, host, created_at) VALUES ($1, $2, $3)
ON CONFLICT (email, host) DO UPDATE SET
  created_at      = CASE WHEN watches.unsubscribed_at IS NOT NULL THEN EXCLUDED.created_at ELSE watches.created_at END,
  confirmed_at    = CASE WHEN watches.unsubscribed_at IS NOT NULL THEN NULL ELSE watches.confirmed_at END,
  unsubscribed_at = NULL
RETURNING id, (xmax = 0), confirmed_at IS NOT NULL`, email, host, now).Scan(&id, &inserted, &confirmed)
	switch {
	case err != nil:
		return 0, "", err
	case inserted:
		return id, selfcheck.WatchNew, nil
	case confirmed:
		return id, selfcheck.WatchConfirmed, nil
	}
	return id, selfcheck.WatchUnconfirmed, nil
}

func (d *DB) Host(ctx context.Context, id int64) (string, error) {
	var host string
	err := d.SQL.QueryRowContext(ctx, `SELECT host FROM watches WHERE id = $1`, id).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) {
		return "", selfcheck.ErrNoWatch
	}
	return host, err
}

// updateOne runs an UPDATE that should touch one watch, and reports
// ErrNoWatch if it touched none.
func (d *DB) updateOne(ctx context.Context, q string, args ...any) error {
	res, err := d.SQL.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return selfcheck.ErrNoWatch
	}
	return nil
}

// Confirm activates a watch; a stopped watch cannot be confirmed by an old
// link.
func (d *DB) Confirm(ctx context.Context, id int64, now time.Time) error {
	return d.updateOne(ctx, `UPDATE watches SET confirmed_at = coalesce(confirmed_at, $2) WHERE id = $1 AND unsubscribed_at IS NULL`, id, now)
}

func (d *DB) Unsubscribe(ctx context.Context, id int64, now time.Time) error {
	return d.updateOne(ctx, `UPDATE watches SET unsubscribed_at = coalesce(unsubscribed_at, $2) WHERE id = $1`, id, now)
}

func (d *DB) UnsubscribeAll(ctx context.Context, id int64, now time.Time) error {
	return d.updateOne(ctx, `UPDATE watches SET unsubscribed_at = coalesce(unsubscribed_at, $2)
WHERE email = (SELECT email FROM watches WHERE id = $1)`, id, now)
}

// --- Alerts: alerts.Store ---

func (d *DB) Watches(ctx context.Context) ([]alerts.Watch, error) {
	rows, err := d.SQL.QueryContext(ctx, `SELECT id, email, host FROM watches
WHERE confirmed_at IS NOT NULL AND unsubscribed_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []alerts.Watch
	for rows.Next() {
		w := alerts.Watch{Confirmed: true}
		if err := rows.Scan(&w.ID, &w.Email, &w.Host); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (d *DB) Latest(ctx context.Context, host string) (alerts.Result, bool, error) {
	r := alerts.Result{Host: host}
	var due sql.NullTime
	err := d.SQL.QueryRowContext(ctx, `SELECT verdict, due_by, checked_at FROM check_results
WHERE host = $1 ORDER BY checked_at DESC LIMIT 1`, host).Scan(&r.Verdict, &due, &r.CheckedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if due.Valid {
		r.DueBy = due.Time
	}
	return r, true, nil
}

func (d *DB) Notified(ctx context.Context, id int64) (string, bool, error) {
	var period string
	err := d.SQL.QueryRowContext(ctx, `SELECT period FROM alerts_sent WHERE watch_id = $1 AND kind = 'changed'
ORDER BY seq DESC LIMIT 1`, id).Scan(&period)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	v, _, _ := strings.Cut(period, "@")
	return v, true, nil
}

// Record is the deduplication: the insert succeeds once per key.
func (d *DB) Record(ctx context.Context, a alerts.Alert, at time.Time) (bool, error) {
	res, err := d.SQL.ExecContext(ctx, `INSERT INTO alerts_sent (watch_id, kind, period, sent_at) VALUES ($1, $2, $3, $4)
ON CONFLICT DO NOTHING`, a.WatchID, a.Kind, a.Period, at)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SaveResult stores a re-check. A check that produced no verdict (the name
// did not resolve, no handshake completed) is stored as "no-result".
func (d *DB) SaveResult(ctx context.Context, rep check.Report, dueBy *time.Time) error {
	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	verdict := rep.Verdict
	if verdict == "" {
		verdict = "no-result"
	}
	pq := rep.PQ
	if pq == "" {
		pq = "unknown"
	}
	_, err = d.SQL.ExecContext(ctx, `INSERT INTO check_results (host, checked_at, verdict, pq, due_by, problem, report)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, rep.Host, rep.CheckedAt, verdict, pq, dueBy, rep.Problem, raw)
	return err
}

// --- The re-check queue ---

// Enqueue adds every actively watched name that is not yet queued, due now,
// and removes names no one watches any more.
func (d *DB) Enqueue(ctx context.Context, now time.Time) error {
	if _, err := d.SQL.ExecContext(ctx, `INSERT INTO recheck_queue (host, next_check)
SELECT DISTINCT host, $1::timestamptz FROM watches WHERE confirmed_at IS NOT NULL AND unsubscribed_at IS NULL
ON CONFLICT (host) DO NOTHING`, now); err != nil {
		return err
	}
	_, err := d.SQL.ExecContext(ctx, `DELETE FROM recheck_queue q WHERE NOT EXISTS (
SELECT 1 FROM watches w WHERE w.host = q.host AND w.confirmed_at IS NOT NULL AND w.unsubscribed_at IS NULL)`)
	return err
}

// Claim takes up to n names due for a re-check and moves each one's next
// check to now+every in the same statement, so no other worker takes it.
func (d *DB) Claim(ctx context.Context, now time.Time, n int, every time.Duration) ([]string, error) {
	rows, err := d.SQL.QueryContext(ctx, `UPDATE recheck_queue SET next_check = $2
WHERE host IN (SELECT host FROM recheck_queue WHERE next_check <= $1 ORDER BY next_check, host LIMIT $3 FOR UPDATE SKIP LOCKED)
RETURNING host`, now, now.Add(every), n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hosts []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

// Requeue sets when a name is next due, after a failed re-check.
func (d *DB) Requeue(ctx context.Context, host string, at time.Time) error {
	_, err := d.SQL.ExecContext(ctx, `UPDATE recheck_queue SET next_check = $2 WHERE host = $1`, host, at)
	return err
}

// --- Shared rate limits ---

// Limiter is a token bucket shared by every task (take_token).
type Limiter struct {
	db          *DB
	prefix      string
	rate, burst float64 // tokens per second, bucket size
	failOpen    bool
	log         *slog.Logger
}

// Limiter returns a limiter that allows requests when the database cannot
// answer: the in-process limits and the WAF still apply.
func (d *DB) Limiter(prefix string, rate, burst float64, log *slog.Logger) *Limiter {
	return &Limiter{db: d, prefix: prefix, rate: rate, burst: burst, failOpen: true, log: log}
}

// StrictLimiter returns a limiter that refuses when the database cannot
// answer.
func (d *DB) StrictLimiter(prefix string, rate, burst float64, log *slog.Logger) *Limiter {
	return &Limiter{db: d, prefix: prefix, rate: rate, burst: burst, log: log}
}

func (l *Limiter) Allow(key string) (bool, time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var ok bool
	if err := l.db.SQL.QueryRowContext(ctx, `SELECT take_token($1, $2, $3, now())`, l.prefix+key, l.rate, l.burst).Scan(&ok); err != nil {
		if l.log != nil {
			l.log.Warn("shared limit unavailable", "limit", strings.TrimSuffix(l.prefix, ":"), "fail_open", l.failOpen, "err", err.Error())
		}
		return l.failOpen, time.Second
	}
	if ok {
		return true, 0
	}
	return false, time.Duration(float64(time.Second) / l.rate)
}

// --- The outbox ---

// Outbox is the self-check's Mailer: it writes the message for the alerts
// service to send, so the self-check needs no AWS credentials.
type Outbox struct{ db *DB }

func (d *DB) Outbox() Outbox { return Outbox{d} }

func (o Outbox) Send(ctx context.Context, m alerts.Message) error {
	_, err := o.db.SQL.ExecContext(ctx, `INSERT INTO outbox (email, subject, body, unsubscribe) VALUES ($1, $2, $3, $4)`,
		m.To, m.Subject, m.Body, m.Unsubscribe)
	return err
}

// MaxAttempts is how often a message is tried before it is dropped.
const MaxAttempts = 5

// retryAfter is the wait before attempt n+1.
func retryAfter(n int) time.Duration {
	return []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour}[min(n, 4)]
}

// Permanent is implemented by send errors that retrying cannot fix.
type Permanent interface{ Permanent() bool }

// DrainResult counts what one pass did, by message id (never address).
type DrainResult struct {
	Sent, Retried int
	Dropped       []int64
	Errors        []string
}

// Drain sends up to limit due messages. The batch is claimed with SKIP
// LOCKED inside one transaction: a sent message is deleted in it, a failed
// one is rescheduled with a longer delay, or dropped after MaxAttempts or a
// permanent refusal. Two senders never send the same row; a crash after a
// send and before the commit sends that message again on the next pass.
func (o Outbox) Drain(ctx context.Context, send func(context.Context, alerts.Message) error, limit int) (DrainResult, error) {
	var res DrainResult
	tx, err := o.db.SQL.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, email, subject, body, unsubscribe, attempts FROM outbox
WHERE next_attempt <= now() ORDER BY next_attempt, id LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
	if err != nil {
		return res, err
	}
	type row struct {
		id       int64
		m        alerts.Message
		attempts int
	}
	var batch []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.m.To, &r.m.Subject, &r.m.Body, &r.m.Unsubscribe, &r.attempts); err != nil {
			rows.Close()
			return res, err
		}
		batch = append(batch, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	for _, r := range batch {
		serr := send(ctx, r.m)
		var p Permanent
		switch {
		case serr == nil:
			_, err = tx.ExecContext(ctx, `DELETE FROM outbox WHERE id = $1`, r.id)
			res.Sent++
		case r.attempts+1 >= MaxAttempts || errors.As(serr, &p) && p.Permanent():
			_, err = tx.ExecContext(ctx, `DELETE FROM outbox WHERE id = $1`, r.id)
			res.Dropped = append(res.Dropped, r.id)
			res.Errors = append(res.Errors, fmt.Sprintf("message %d: %v", r.id, serr))
		default:
			_, err = tx.ExecContext(ctx, `UPDATE outbox SET attempts = attempts + 1, next_attempt = now() + $2::interval, last_error = left($3, 500)
WHERE id = $1`, r.id, fmt.Sprintf("%d seconds", int(retryAfter(r.attempts).Seconds())), serr.Error())
			res.Retried++
			res.Errors = append(res.Errors, fmt.Sprintf("message %d: %v", r.id, serr))
		}
		if err != nil {
			return res, err
		}
	}
	return res, tx.Commit()
}

// --- Opt-outs ---

func (d *DB) OptOuts(ctx context.Context) ([]string, error) {
	rows, err := d.SQL.QueryContext(ctx, `SELECT domain FROM optout_domains ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// AddOptOut records an owner's request. It also stops every watch of the
// domain and its subdomains, since those names can no longer be checked.
func (d *DB) AddOptOut(ctx context.Context, domain, reason string, now time.Time) (stopped int64, err error) {
	domain, err = guard.NormalizeHost(domain)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(reason) == "" {
		return 0, errors.New("give a reason, such as who asked and when")
	}
	tx, err := d.SQL.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO optout_domains (domain, added_at, reason) VALUES ($1, $2, $3)
ON CONFLICT (domain) DO UPDATE SET reason = EXCLUDED.reason`, domain, now, reason); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE watches SET unsubscribed_at = $2
WHERE unsubscribed_at IS NULL AND (host = $1 OR right(host, length($1) + 1) = '.' || $1)`, domain, now)
	if err != nil {
		return 0, err
	}
	stopped, _ = res.RowsAffected()
	return stopped, tx.Commit()
}

func (d *DB) RemoveOptOut(ctx context.Context, domain string) (bool, error) {
	domain, err := guard.NormalizeHost(domain)
	if err != nil {
		return false, err
	}
	res, err := d.SQL.ExecContext(ctx, `DELETE FROM optout_domains WHERE domain = $1`, domain)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// --- Retention ---

// Purged counts what one purge deleted.
type Purged struct {
	Watches, Results, Buckets int64
}

// Purge deletes personal data and old rows: unconfirmed watches after 7
// days, stopped ones after 30 (their sent alerts go with them), check
// results older than 30 days except each name's latest, and rate buckets
// idle for 2 days (by then every bucket would have refilled).
func (d *DB) Purge(ctx context.Context, now time.Time) (Purged, error) {
	var p Purged
	steps := []struct {
		n *int64
		q string
	}{
		{&p.Watches, `DELETE FROM watches WHERE (confirmed_at IS NULL AND created_at < $1::timestamptz - interval '7 days')
   OR (unsubscribed_at IS NOT NULL AND unsubscribed_at < $1::timestamptz - interval '30 days')`},
		{&p.Results, `DELETE FROM check_results c WHERE c.checked_at < $1::timestamptz - interval '30 days'
   AND c.id <> (SELECT id FROM check_results l WHERE l.host = c.host ORDER BY l.checked_at DESC, l.id DESC LIMIT 1)`},
		{&p.Buckets, `DELETE FROM rate_buckets WHERE updated_at < $1::timestamptz - interval '2 days'`},
	}
	for _, s := range steps {
		res, err := d.SQL.ExecContext(ctx, s.q, now)
		if err != nil {
			return p, err
		}
		*s.n, _ = res.RowsAffected()
	}
	return p, nil
}
