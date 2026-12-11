package alertsvc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/pgstore"
	"github.com/paymanprime/rotation_pqc/internal/pgtest"
)

type mailbox struct {
	mu   sync.Mutex
	msgs []alerts.Message
	down bool
}

func (b *mailbox) Send(_ context.Context, m alerts.Message) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.down {
		return errors.New("ses: HTTP 503")
	}
	b.msgs = append(b.msgs, m)
	return nil
}

// From sign-up to alert: the self-check writes the confirmation to the
// outbox and the service sends it; once confirmed, the first result is the
// silent baseline, a change of verdict is sent with a one-click
// unsubscribe header, and a failed re-check is tried again in minutes.
func TestService(t *testing.T) {
	db := &pgstore.DB{SQL: pgtest.DB(t)}
	ctx := context.Background()
	var mu sync.Mutex
	verdict := map[string]string{"api.example.com": "fail"}
	calls := 0
	prober := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		h := r.URL.Query().Get("host")
		v, ok := verdict[h]
		if !ok || r.URL.Path != "/internal/v1/check" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		json.NewEncoder(w).Encode(check.Report{Host: h, Verdict: v, PQ: "yes", CheckedAt: time.Now()})
	}))
	defer prober.Close()
	box := &mailbox{}
	s := &Service{DB: db, Mail: box, Links: alerts.Links{Key: make([]byte, 32), BaseURL: "https://check.example.com"},
		Prober: prober.URL, HTTP: prober.Client(), Deadline: time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), Margin: 7,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Every: time.Hour, Batch: 100, Parallel: 2, MailPerSecond: 1000}

	now := time.Date(2027, 1, 20, 10, 0, 0, 0, time.UTC)
	id, _, _ := db.Create(ctx, "ops@b.example", "api.example.com", now)
	db.Outbox().Send(ctx, alerts.Message{To: "ops@b.example", Subject: "Confirm alerts for api.example.com", Body: "link"})
	if r, err := s.Drain(ctx); err != nil || r.Sent != 1 || len(box.msgs) != 1 {
		t.Fatalf("confirmation not sent: %+v %v", r, err)
	}
	db.Confirm(ctx, id, now)
	other, _, _ := db.Create(ctx, "ops@b.example", "flaky.example.com", now)
	db.Confirm(ctx, other, now)

	r, err := s.Cycle(ctx, now)
	if err != nil || r.Checked != 1 || r.Failed != 1 || r.Sent != 0 {
		t.Fatalf("first cycle: %+v %v", r, err)
	}
	// The failed name is due again in five minutes, the good one in an hour.
	if r, _ := s.Cycle(ctx, now.Add(6*time.Minute)); r.Checked+r.Failed != 1 {
		t.Fatalf("retry cycle: %+v", r)
	}
	mu.Lock()
	verdict["api.example.com"] = "pass"
	mu.Unlock()
	r, err = s.Cycle(ctx, now.Add(time.Hour))
	if err != nil || r.Checked != 1 || r.Sent != 1 {
		t.Fatalf("change cycle: %+v %v", r, err)
	}
	box.down = true
	if r, _ := s.Drain(ctx); r.Retried != 1 {
		t.Fatalf("SES outage not retried: %+v", r)
	}
	box.down = false
	db.SQL.Exec(`UPDATE outbox SET next_attempt = now()`)
	if r, err := s.Drain(ctx); err != nil || r.Sent != 1 {
		t.Fatalf("retry: %+v %v", r, err)
	}
	m := box.msgs[len(box.msgs)-1]
	if !strings.Contains(m.Body, "changed from fail to pass") || !strings.HasPrefix(m.Unsubscribe, "https://check.example.com/unsubscribe?t=") {
		t.Fatalf("alert: %+v", m)
	}
	// Nothing more is due within the hour.
	if r, _ := s.Cycle(ctx, now.Add(time.Hour+time.Minute)); r.Checked != 0 || r.Sent != 0 {
		t.Fatalf("idle cycle: %+v", r)
	}
	// Run stops when its context ends.
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s.Run(rctx, time.Hour, 10*time.Millisecond); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
