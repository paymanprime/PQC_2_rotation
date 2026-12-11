package alerts

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

type mailbox struct {
	msgs []string
	raw  []Message
	fail string // address whose messages fail
}

func (m *mailbox) Send(_ context.Context, msg Message) error {
	if msg.To == m.fail {
		return errors.New("refused")
	}
	m.msgs = append(m.msgs, msg.To+": "+msg.Body)
	m.raw = append(m.raw, msg)
	return nil
}

var testLinks = Links{Key: []byte("0123456789abcdef0123456789abcdef"), BaseURL: "https://check.example.com"}

func TestToken(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	tok := Token(key, "unsubscribe", 42, now.Add(24*time.Hour))
	if id, err := Check(key, "unsubscribe", tok, now); err != nil || id != 42 {
		t.Fatalf("%d %v", id, err)
	}
	if _, err := Check(key, "confirm", tok, now); err == nil {
		t.Fatal("token valid for another purpose")
	}
	if _, err := Check(key, "unsubscribe", tok, now.Add(25*time.Hour)); err == nil {
		t.Fatal("expired token accepted")
	}
	bad := []byte(tok)
	bad[3] ^= 1
	if _, err := Check(key, "unsubscribe", string(bad), now); err == nil {
		t.Fatal("altered token accepted")
	}
}

// TestSeason runs the scheduler daily from launch to the day after the
// deadline for a name that fails throughout, then passes from 10 March.
func TestSeason(t *testing.T) {
	d := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	s := NewMemory()
	s.W = []Watch{
		{ID: 1, Email: "ops@a.example", Host: "api.a.example", Confirmed: true},
		{ID: 2, Email: "ops@a.example", Host: "www.a.example", Confirmed: true}, // passes all season
		{ID: 3, Email: "x@b.example", Host: "api.a.example", Confirmed: false},  // never confirmed
		{ID: 4, Email: "y@c.example", Host: "api.a.example", Confirmed: true, Unsubscribed: true},
	}
	mb := &mailbox{}
	var reminders []string
	for day := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC); day.Before(d.AddDate(0, 0, 2)); day = day.AddDate(0, 0, 1) {
		verdict := "fail"
		if !day.Before(time.Date(2027, 3, 10, 0, 0, 0, 0, time.UTC)) {
			verdict = "pass"
		}
		s.Results["api.a.example"] = Result{Host: "api.a.example", Verdict: verdict, DueBy: d.AddDate(0, 0, -7), CheckedAt: day}
		s.Results["www.a.example"] = Result{Host: "www.a.example", Verdict: "pass", CheckedAt: day}
		before := len(mb.msgs)
		if _, err := Run(context.Background(), s, mb, testLinks, day); err != nil {
			t.Fatal(err)
		}
		// A second scheduler run the same day (a retry, a second task) sends nothing.
		if n, _ := Run(context.Background(), s, mb, testLinks, day); n != 0 {
			t.Fatalf("%s: duplicate send", day)
		}
		for _, m := range mb.msgs[before:] {
			if strings.Contains(m, "action is due") {
				reminders = append(reminders, day.Format("01-02"))
			}
		}
	}
	// Due date 8 March: reminders 30, 14, 7 and 1 days before it.
	want := []string{"02-06", "02-22", "03-01", "03-07"}
	if strings.Join(reminders, ",") != strings.Join(want, ",") {
		t.Fatalf("reminders on %v, want %v", reminders, want)
	}
	changes := 0
	for _, m := range mb.msgs {
		if strings.Contains(m, "changed from fail to pass") {
			changes++
		}
		if strings.HasPrefix(m, "x@b.example") || strings.HasPrefix(m, "y@c.example") {
			t.Fatalf("message to unconfirmed or unsubscribed address: %s", m)
		}
	}
	if changes != 1 || len(mb.msgs) != 5 {
		t.Fatalf("%d change messages, %d messages: %q", changes, len(mb.msgs), mb.msgs)
	}
}

// Each message carries a link per name that stops alerts for that name, and
// a one-click header link that stops them all; the links are tokens for the
// right watches and purposes.
func TestComposeLinks(t *testing.T) {
	now := time.Date(2027, 2, 6, 6, 0, 0, 0, time.UTC)
	m := Compose("ops@a.example", []Alert{
		{WatchID: 7, Host: "www.a.example", Text: "www.a.example is fail"},
		{WatchID: 3, Host: "api.a.example", Text: "api.a.example is fail"},
		{WatchID: 7, Host: "www.a.example", Text: "www.a.example changed"},
	}, testLinks, now)
	if strings.Count(m.Body, "/unsubscribe?t=") != 3 || m.To != "ops@a.example" {
		t.Fatalf("body:\n%s", m.Body)
	}
	u, err := url.Parse(m.Unsubscribe)
	if err != nil || u.Host != "check.example.com" || u.Path != "/unsubscribe" {
		t.Fatalf("List-Unsubscribe %q", m.Unsubscribe)
	}
	if id, err := Check(testLinks.Key, PurposeUnsubscribeAll, u.Query().Get("t"), now.AddDate(0, 6, 0)); err != nil || id != 3 {
		t.Fatalf("unsubscribe-all token: %d %v", id, err)
	}
	if _, err := Check(testLinks.Key, PurposeUnsubscribe, u.Query().Get("t"), now); err == nil {
		t.Fatal("unsubscribe-all token accepted as a single unsubscribe")
	}
	c, _ := url.Parse(testLinks.Confirm(9, now))
	if _, err := Check(testLinks.Key, PurposeConfirm, c.Query().Get("t"), now.Add(ConfirmValid+time.Second)); err == nil {
		t.Fatal("confirmation link outlives the unconfirmed watch")
	}
}

// A failure to send to one address does not stop messages to the others.
func TestRunContinuesAfterFailure(t *testing.T) {
	now := time.Date(2027, 2, 6, 6, 0, 0, 0, time.UTC)
	due := time.Date(2027, 3, 8, 0, 0, 0, 0, time.UTC)
	s := NewMemory()
	s.W = []Watch{{ID: 1, Email: "a@a.example", Host: "x.example", Confirmed: true}, {ID: 2, Email: "b@b.example", Host: "x.example", Confirmed: true}}
	s.Results["x.example"] = Result{Host: "x.example", Verdict: "fail", DueBy: due, CheckedAt: now}
	mb := &mailbox{fail: "a@a.example"}
	n, err := Run(context.Background(), s, mb, testLinks, now)
	if n != 1 || err == nil || len(mb.raw) != 1 || mb.raw[0].To != "b@b.example" {
		t.Fatalf("sent %d, err %v, %v", n, err, mb.msgs)
	}
	if strings.Contains(err.Error(), "a@a.example") {
		t.Fatalf("error names the address: %v", err)
	}
}

func TestDueBy(t *testing.T) {
	d := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	if DueBy("pass", d, 7) != nil || DueBy("", d, 7) != nil {
		t.Fatal("a pass has a due date")
	}
	if got := DueBy("fail", d, 7); got == nil || !got.Equal(time.Date(2027, 3, 8, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("due %v", got)
	}
}
