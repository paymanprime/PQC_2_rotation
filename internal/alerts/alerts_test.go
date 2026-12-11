package alerts

import (
	"strings"
	"testing"
	"time"
)

type mailbox struct{ msgs []string }

func (m *mailbox) Send(to, subject, body string) error {
	m.msgs = append(m.msgs, to+": "+body)
	return nil
}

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
		if _, err := Run(s, mb, day); err != nil {
			t.Fatal(err)
		}
		// A second scheduler run the same day (a retry, a second task) sends nothing.
		if n, _ := Run(s, mb, day); n != 0 {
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
