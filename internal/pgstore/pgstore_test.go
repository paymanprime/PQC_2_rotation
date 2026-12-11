package pgstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/pgtest"
	"github.com/paymanprime/rotation_pqc/internal/selfcheck"
)

var ctx = context.Background()

func newDB(t *testing.T) *DB { return &DB{SQL: pgtest.DB(t)} }

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestWatchLifecycle(t *testing.T) {
	d := newDB(t)
	now := time.Date(2027, 1, 20, 10, 0, 0, 0, time.UTC)
	id, st, err := d.Create(ctx, "ops@b.example", "api.example.com", now)
	if err != nil || st != selfcheck.WatchNew {
		t.Fatal(st, err)
	}
	if id2, st, _ := d.Create(ctx, "ops@b.example", "api.example.com", now); id2 != id || st != selfcheck.WatchUnconfirmed {
		t.Fatalf("repeat: %d %s", id2, st)
	}
	if h, err := d.Host(ctx, id); err != nil || h != "api.example.com" {
		t.Fatal(h, err)
	}
	if err := d.Confirm(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	if _, st, _ := d.Create(ctx, "ops@b.example", "api.example.com", now); st != selfcheck.WatchConfirmed {
		t.Fatalf("after confirm: %s", st)
	}
	other, _, _ := d.Create(ctx, "ops@b.example", "www.example.com", now)
	d.Confirm(ctx, other, now)
	stranger, _, _ := d.Create(ctx, "x@c.example", "www.example.com", now)
	d.Confirm(ctx, stranger, now)
	ws, _ := d.Watches(ctx)
	if len(ws) != 3 {
		t.Fatalf("%d active watches", len(ws))
	}
	// Stopping all of one address leaves other addresses alone.
	if err := d.UnsubscribeAll(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	if ws, _ := d.Watches(ctx); len(ws) != 1 || ws[0].Email != "x@c.example" {
		t.Fatalf("after unsubscribe-all: %+v", ws)
	}
	// An old confirmation link cannot restart a stopped watch.
	if err := d.Confirm(ctx, id, now); !errors.Is(err, selfcheck.ErrNoWatch) {
		t.Fatalf("confirm after stop: %v", err)
	}
	// Asking again does, as unconfirmed, with a new date for the purge.
	later := now.Add(48 * time.Hour)
	if id3, st, _ := d.Create(ctx, "ops@b.example", "api.example.com", later); id3 != id || st != selfcheck.WatchUnconfirmed {
		t.Fatalf("restart: %d %s", id3, st)
	}
	var created time.Time
	d.SQL.QueryRow(`SELECT created_at FROM watches WHERE id = $1`, id).Scan(&created)
	if !created.Equal(later) {
		t.Fatalf("restart kept the old creation date %v", created)
	}
	for _, f := range []func(context.Context, int64, time.Time) error{d.Confirm, d.Unsubscribe, d.UnsubscribeAll} {
		if err := f(ctx, 999999, now); !errors.Is(err, selfcheck.ErrNoWatch) {
			t.Fatalf("missing watch: %v", err)
		}
	}
	if _, err := d.Host(ctx, 999999); !errors.Is(err, selfcheck.ErrNoWatch) {
		t.Fatal(err)
	}
	if _, _, err := d.Create(ctx, "Ops@B.example", "api.example.com", now); err == nil {
		t.Fatal("mixed-case address accepted by the database")
	}
}

// The season of TestSeason in internal/alerts, run against PostgreSQL:
// the same five messages, no duplicates on a second run each day.
func TestSeasonInPostgres(t *testing.T) {
	d := newDB(t)
	start := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	deadline := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	mk := func(email, host string, confirm, stop bool) {
		id, _, err := d.Create(ctx, email, host, start)
		if err != nil {
			t.Fatal(err)
		}
		if confirm {
			d.Confirm(ctx, id, start)
		}
		if stop {
			d.Unsubscribe(ctx, id, start)
		}
	}
	mk("ops@a.example", "api.a.example", true, false)
	mk("ops@a.example", "www.a.example", true, false)
	mk("x@b.example", "api.a.example", false, false)
	mk("y@c.example", "api.a.example", true, true)
	box := &mailbox{}
	links := alerts.Links{Key: make([]byte, 32), BaseURL: "https://check.example.com"}
	var reminders []string
	for day := start; day.Before(deadline.AddDate(0, 0, 2)); day = day.AddDate(0, 0, 1) {
		verdict := "fail"
		if !day.Before(time.Date(2027, 3, 10, 0, 0, 0, 0, time.UTC)) {
			verdict = "pass"
		}
		for host, v := range map[string]string{"api.a.example": verdict, "www.a.example": "pass"} {
			if err := d.SaveResult(ctx, check.Report{Host: host, Verdict: v, CheckedAt: day, PQ: "yes"}, alerts.DueBy(v, deadline, 7)); err != nil {
				t.Fatal(err)
			}
		}
		before := len(box.msgs)
		if _, err := alerts.Run(ctx, d, box, links, day); err != nil {
			t.Fatal(err)
		}
		if n, err := alerts.Run(ctx, d, box, links, day); n != 0 || err != nil {
			t.Fatalf("%s: second run sent %d (%v)", day, n, err)
		}
		for _, m := range box.msgs[before:] {
			if strings.Contains(m.Body, "action is due") {
				reminders = append(reminders, day.Format("01-02"))
			}
		}
	}
	if got := strings.Join(reminders, ","); got != "02-06,02-22,03-01,03-07" {
		t.Fatalf("reminders on %s", got)
	}
	if len(box.msgs) != 5 || !strings.Contains(box.msgs[4].Body, "changed from fail to pass") {
		t.Fatalf("%d messages; last: %q", len(box.msgs), box.msgs[len(box.msgs)-1].Body)
	}
	for _, m := range box.msgs {
		if m.To != "ops@a.example" || m.Unsubscribe == "" {
			t.Fatalf("message to %s, unsubscribe %q", m.To, m.Unsubscribe)
		}
	}
}

type mailbox struct {
	mu   sync.Mutex
	msgs []alerts.Message
	fail func(alerts.Message) error
}

func (b *mailbox) Send(_ context.Context, m alerts.Message) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail != nil {
		if err := b.fail(m); err != nil {
			return err
		}
	}
	b.msgs = append(b.msgs, m)
	return nil
}

func TestResults(t *testing.T) {
	d := newDB(t)
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, ok, err := d.Latest(ctx, "a.example"); ok || err != nil {
		t.Fatal(ok, err)
	}
	d.SaveResult(ctx, check.Report{Host: "a.example", Verdict: "fail", CheckedAt: t0}, alerts.DueBy("fail", t0.AddDate(0, 2, 0), 7))
	d.SaveResult(ctx, check.Report{Host: "a.example", CheckedAt: t0.Add(time.Hour), Problem: "the name did not resolve"}, alerts.DueBy("", t0, 7))
	r, ok, err := d.Latest(ctx, "a.example")
	if !ok || err != nil || r.Verdict != "no-result" || !r.DueBy.IsZero() {
		t.Fatalf("%+v %v %v", r, ok, err)
	}
	if err := d.SaveResult(ctx, check.Report{Host: "a.example", Verdict: "maybe", CheckedAt: t0}, nil); err == nil {
		t.Fatal("unknown verdict accepted")
	}
}

// The concurrency line of the plan's SQL test, from Go: 200 takes from
// parallel sessions against a bucket of 20 with no refill grant exactly 20.
func TestSharedLimiter(t *testing.T) {
	d := newDB(t)
	l := d.Limiter("t:", 0, 20, quiet)
	var mu sync.Mutex
	granted := 0
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if ok, _ := l.Allow("shared"); ok {
					mu.Lock()
					granted++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if granted != 20 {
		t.Fatalf("%d of 200 granted from a bucket of 20", granted)
	}
	if ok, wait := d.Limiter("t:", 0.5, 1, quiet).Allow("refill"); !ok || wait != 0 {
		t.Fatal("first take refused")
	}
	if ok, wait := d.Limiter("t:", 0.5, 1, quiet).Allow("refill"); ok || wait != 2*time.Second {
		t.Fatalf("second take: %v %v", ok, wait)
	}
	// Prefixes keep limits apart.
	if ok, _ := d.Limiter("u:", 0, 1, quiet).Allow("shared"); !ok {
		t.Fatal("prefix not applied")
	}
	broken, _ := Open("postgres://nobody:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if ok, _ := broken.Limiter("t:", 1, 1, quiet).Allow("k"); !ok {
		t.Fatal("limiter did not fail open")
	}
	if ok, _ := broken.StrictLimiter("t:", 1, 1, quiet).Allow("k"); ok {
		t.Fatal("strict limiter did not fail closed")
	}
}

type permanent struct{}

func (permanent) Error() string   { return "rejected" }
func (permanent) Permanent() bool { return true }

func TestOutbox(t *testing.T) {
	d := newDB(t)
	o := d.Outbox()
	for i := 0; i < 30; i++ {
		if err := o.Send(ctx, alerts.Message{To: fmt.Sprintf("u%d@a.example", i), Subject: "Confirm", Body: "link", Unsubscribe: "https://x/u"}); err != nil {
			t.Fatal(err)
		}
	}
	// Two senders at once share the rows without overlap.
	a, b := &mailbox{}, &mailbox{}
	slow := func(alerts.Message) error { time.Sleep(10 * time.Millisecond); return nil }
	a.fail, b.fail = slow, slow
	var wg sync.WaitGroup
	for _, m := range []*mailbox{a, b} {
		wg.Add(1)
		go func(m *mailbox) {
			defer wg.Done()
			if _, err := o.Drain(ctx, m.Send, 20); err != nil {
				t.Error(err)
			}
		}(m)
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, m := range append(a.msgs, b.msgs...) {
		if seen[m.To] {
			t.Fatalf("%s sent twice", m.To)
		}
		seen[m.To] = true
		if m.Unsubscribe != "https://x/u" {
			t.Fatal("unsubscribe URL lost in the outbox")
		}
	}
	var left int
	d.SQL.QueryRow(`SELECT count(*) FROM outbox`).Scan(&left)
	if len(seen)+left != 30 || len(a.msgs) == 0 || len(b.msgs) == 0 {
		t.Fatalf("sent %d+%d, %d left", len(a.msgs), len(b.msgs), left)
	}
	d.SQL.Exec(`DELETE FROM outbox`)

	// A failing message does not block the others; it is retried later,
	// and dropped after MaxAttempts or at once if the refusal is permanent.
	o.Send(ctx, alerts.Message{To: "flaky@a.example", Subject: "s", Body: "b"})
	o.Send(ctx, alerts.Message{To: "bad@a.example", Subject: "s", Body: "b"})
	o.Send(ctx, alerts.Message{To: "good@a.example", Subject: "s", Body: "b"})
	box := &mailbox{fail: func(m alerts.Message) error {
		switch m.To {
		case "flaky@a.example":
			return errors.New("ses: HTTP 503")
		case "bad@a.example":
			return permanent{}
		}
		return nil
	}}
	res, err := o.Drain(ctx, box.Send, 10)
	if err != nil || res.Sent != 1 || res.Retried != 1 || len(res.Dropped) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, e := range res.Errors {
		if strings.Contains(e, "@") {
			t.Fatalf("drain error names an address: %s", e)
		}
	}
	if res, _ := o.Drain(ctx, box.Send, 10); res.Sent+res.Retried+len(res.Dropped) != 0 {
		t.Fatalf("retried before its delay: %+v", res)
	}
	for i := 1; i < MaxAttempts; i++ {
		d.SQL.Exec(`UPDATE outbox SET next_attempt = now() - interval '1 second'`)
		res, _ = o.Drain(ctx, box.Send, 10)
	}
	if len(res.Dropped) != 1 {
		t.Fatalf("not dropped after %d attempts: %+v", MaxAttempts, res)
	}
	d.SQL.QueryRow(`SELECT count(*) FROM outbox`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d messages left", left)
	}
}

func TestOptOuts(t *testing.T) {
	d := newDB(t)
	now := time.Date(2027, 1, 20, 10, 0, 0, 0, time.UTC)
	for _, h := range []string{"example.net", "www.example.net", "notexample.net"} {
		id, _, _ := d.Create(ctx, "ops@b.example", h, now)
		d.Confirm(ctx, id, now)
	}
	stopped, err := d.AddOptOut(ctx, "Example.NET.", "owner asked by e-mail, 20 Jan", now)
	if err != nil || stopped != 2 {
		t.Fatalf("stopped %d: %v", stopped, err)
	}
	if ws, _ := d.Watches(ctx); len(ws) != 1 || ws[0].Host != "notexample.net" {
		t.Fatalf("watches left: %+v", ws)
	}
	list, _ := d.OptOuts(ctx)
	if strings.Join(list, ",") != "example.net" {
		t.Fatalf("list %v", list)
	}
	if _, err := d.AddOptOut(ctx, "10.0.0.1", "x", now); err == nil {
		t.Fatal("IP literal accepted as an opt-out")
	}
	if _, err := d.AddOptOut(ctx, "example.org", " ", now); err == nil {
		t.Fatal("opt-out without a reason accepted")
	}
	if ok, err := d.RemoveOptOut(ctx, "example.net"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, _ := d.RemoveOptOut(ctx, "example.net"); ok {
		t.Fatal("removed twice")
	}
}

func TestRecheckQueue(t *testing.T) {
	d := newDB(t)
	now := time.Date(2027, 1, 20, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		id, _, _ := d.Create(ctx, "ops@b.example", fmt.Sprintf("h%d.example", i), now)
		d.Confirm(ctx, id, now)
	}
	unconfirmed, _, _ := d.Create(ctx, "ops@b.example", "never.example", now)
	_ = unconfirmed
	if err := d.Enqueue(ctx, now); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var all []string
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hs, err := d.Claim(ctx, now, 5, time.Hour)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			all = append(all, hs...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Strings(all)
	for i := 1; i < len(all); i++ {
		if all[i] == all[i-1] {
			t.Fatalf("%s claimed twice", all[i])
		}
	}
	if len(all) != 10 {
		t.Fatalf("claimed %d of 10: %v", len(all), all)
	}
	if hs, _ := d.Claim(ctx, now.Add(59*time.Minute), 100, time.Hour); len(hs) != 0 {
		t.Fatalf("claimed again within the hour: %v", hs)
	}
	if hs, _ := d.Claim(ctx, now.Add(time.Hour), 100, time.Hour); len(hs) != 10 {
		t.Fatalf("due again after the hour: %d", len(hs))
	}
	// A name no one watches any more leaves the queue.
	ws, _ := d.Watches(ctx)
	d.Unsubscribe(ctx, ws[0].ID, now)
	d.Enqueue(ctx, now)
	var n int
	d.SQL.QueryRow(`SELECT count(*) FROM recheck_queue`).Scan(&n)
	if n != 9 {
		t.Fatalf("%d queued after an unsubscribe", n)
	}
}

func TestPurge(t *testing.T) {
	d := newDB(t)
	now := time.Date(2027, 2, 20, 10, 0, 0, 0, time.UTC)
	old, _, _ := d.Create(ctx, "old@b.example", "x.example", now.AddDate(0, 0, -8)) // never confirmed
	_ = old
	gone, _, _ := d.Create(ctx, "gone@b.example", "x.example", now.AddDate(0, 0, -90))
	d.Confirm(ctx, gone, now.AddDate(0, 0, -89))
	d.Unsubscribe(ctx, gone, now.AddDate(0, 0, -31))
	d.Record(ctx, alerts.Alert{WatchID: gone, Kind: "reminder", Period: "T-30"}, now.AddDate(0, 0, -40))
	recent, _, _ := d.Create(ctx, "new@b.example", "x.example", now.AddDate(0, 0, -2)) // unconfirmed, young
	keep, _, _ := d.Create(ctx, "keep@b.example", "x.example", now.AddDate(0, 0, -60))
	d.Confirm(ctx, keep, now.AddDate(0, 0, -60))
	for i := 0; i < 3; i++ {
		d.SaveResult(ctx, check.Report{Host: "x.example", Verdict: "fail", CheckedAt: now.AddDate(0, 0, -60+i)}, nil)
		d.SaveResult(ctx, check.Report{Host: "y.example", Verdict: "fail", CheckedAt: now.AddDate(0, 0, -50+i)}, nil)
	}
	d.SaveResult(ctx, check.Report{Host: "x.example", Verdict: "pass", CheckedAt: now}, nil)
	d.SQL.Exec(`INSERT INTO rate_buckets VALUES ('old', 1, $1), ('new', 1, $2)`, now.AddDate(0, 0, -3), now)
	p, err := d.Purge(ctx, now)
	if err != nil || p.Watches != 2 || p.Results != 5 || p.Buckets != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	for _, id := range []int64{recent, keep} {
		if _, err := d.Host(ctx, id); err != nil {
			t.Fatalf("watch %d purged: %v", id, err)
		}
	}
	var sent int
	d.SQL.QueryRow(`SELECT count(*) FROM alerts_sent`).Scan(&sent)
	if sent != 0 {
		t.Fatal("sent alerts of a purged watch kept")
	}
	if r, ok, _ := d.Latest(ctx, "y.example"); !ok || r.Verdict != "fail" {
		t.Fatal("latest result of a name purged")
	}
}
