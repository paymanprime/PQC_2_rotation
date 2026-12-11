// Package alerts sends the e-mails a self-check visitor asked for: a
// confirmation (double opt-in), a message when a watched name's verdict
// changes, and reminders before the deadline while it is not passing. Every
// message is recorded under a unique key before it is sent, so a restart,
// a retry or a second scheduler never sends it twice.
package alerts

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Token is an HMAC-SHA256 over purpose, watch id and expiry. It is the only
// credential a confirmation or unsubscribe link carries.
func Token(key []byte, purpose string, watch int64, expires time.Time) string {
	msg := make([]byte, 16)
	binary.BigEndian.PutUint64(msg, uint64(watch))
	binary.BigEndian.PutUint64(msg[8:], uint64(expires.Unix()))
	m := hmac.New(sha256.New, key)
	m.Write([]byte(purpose + "\x00"))
	m.Write(msg)
	return base64.RawURLEncoding.EncodeToString(append(msg, m.Sum(nil)...))
}

var ErrToken = errors.New("invalid or expired link")

// Check returns the watch id a token names if it is genuine, for this
// purpose, and unexpired.
func Check(key []byte, purpose, tok string, now time.Time) (int64, error) {
	b, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(b) != 16+sha256.Size {
		return 0, ErrToken
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(purpose + "\x00"))
	m.Write(b[:16])
	if !hmac.Equal(m.Sum(nil), b[16:]) {
		return 0, ErrToken
	}
	if exp := time.Unix(int64(binary.BigEndian.Uint64(b[8:16])), 0); now.After(exp) {
		return 0, ErrToken
	}
	return int64(binary.BigEndian.Uint64(b[:8])), nil
}

type Watch struct {
	ID           int64
	Email        string
	Host         string
	Confirmed    bool
	Unsubscribed bool
}

type Result struct {
	Host      string
	Verdict   string
	DueBy     time.Time // the action date from the deadline engine, or the CA deadline
	CheckedAt time.Time
}

type Alert struct {
	WatchID int64
	Email   string
	Host    string
	Kind    string // changed, reminder
	Period  string // dedupe key within a kind
	Text    string
}

// Store is implemented by PostgreSQL in production (see the migration's
// alerts_sent table) and in memory for tests.
type Store interface {
	Watches() []Watch
	Latest(host string) (Result, bool)
	Notified(watch int64) (verdict string, ok bool) // verdict in the last "changed" message
	// Record inserts the alert's key and reports whether it was new; only a
	// new key may be sent.
	Record(a Alert, at time.Time) bool
}

type Mailer interface {
	Send(to, subject, body string) error
}

// Reminder offsets before the due date.
var Offsets = []int{30, 14, 7, 1}

// Due returns the alerts one watch needs at now.
func Due(w Watch, r Result, notified string, hasNotified bool, now time.Time) []Alert {
	if !w.Confirmed || w.Unsubscribed {
		return nil
	}
	var out []Alert
	if hasNotified && r.Verdict != notified {
		out = append(out, Alert{WatchID: w.ID, Email: w.Email, Host: w.Host, Kind: "changed",
			Period: r.Verdict + "@" + r.CheckedAt.UTC().Format("2006-01-02"),
			Text:   fmt.Sprintf("%s changed from %s to %s (checked %s).", w.Host, notified, r.Verdict, r.CheckedAt.UTC().Format("2 Jan 15:04 MST"))})
	}
	if r.Verdict == "pass" || r.DueBy.IsZero() {
		return out
	}
	// Whole calendar days between today and the due date, both in UTC.
	days := int(r.DueBy.UTC().Truncate(24*time.Hour).Sub(now.UTC().Truncate(24*time.Hour)).Hours() / 24)
	for _, d := range Offsets {
		if days <= d && days > d-reminderWindow(d) {
			out = append(out, Alert{WatchID: w.ID, Email: w.Email, Host: w.Host, Kind: "reminder", Period: fmt.Sprintf("T-%d", d),
				Text: fmt.Sprintf("%s is %s; action is due by %s (%d days).", w.Host, r.Verdict, r.DueBy.UTC().Format("2 January 2006"), days)})
			break
		}
	}
	return out
}

// reminderWindow lets a reminder still go out if the scheduler missed its
// exact day, without sending an older reminder after a newer one is due.
func reminderWindow(d int) int {
	switch d {
	case 30:
		return 16
	case 14:
		return 7
	case 7:
		return 6
	}
	return 1
}

// Run computes due alerts, records each, and sends one message per
// address with everything new for it.
func Run(s Store, m Mailer, now time.Time) (sent int, err error) {
	byEmail := map[string][]Alert{}
	for _, w := range s.Watches() {
		r, ok := s.Latest(w.Host)
		if !ok {
			continue
		}
		v, has := s.Notified(w.ID)
		if !has {
			// First result after confirmation: the confirmation message
			// already showed it, so it becomes the baseline silently.
			s.Record(Alert{WatchID: w.ID, Kind: "changed", Period: r.Verdict + "@baseline"}, now)
		}
		for _, a := range Due(w, r, v, has, now) {
			if s.Record(a, now) {
				byEmail[a.Email] = append(byEmail[a.Email], a)
			}
		}
	}
	emails := make([]string, 0, len(byEmail))
	for e := range byEmail {
		emails = append(emails, e)
	}
	sort.Strings(emails)
	for _, e := range emails {
		var lines []string
		for _, a := range byEmail[e] {
			lines = append(lines, "- "+a.Text)
		}
		body := strings.Join(lines, "\n") + "\n\nUnsubscribe or change alerts with the link in your confirmation e-mail.\n"
		if err = m.Send(e, "Chrome P-256 deadline: update on your names", body); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

// Memory is an in-memory Store for tests and the command-line tool.
type Memory struct {
	W       []Watch
	Results map[string]Result
	sent    map[string]bool
	last    map[int64]string
}

func NewMemory() *Memory {
	return &Memory{Results: map[string]Result{}, sent: map[string]bool{}, last: map[int64]string{}}
}

func (m *Memory) Watches() []Watch                 { return m.W }
func (m *Memory) Latest(h string) (Result, bool)   { r, ok := m.Results[h]; return r, ok }
func (m *Memory) Notified(id int64) (string, bool) { v, ok := m.last[id]; return v, ok }
func (m *Memory) Record(a Alert, _ time.Time) bool {
	k := fmt.Sprintf("%d|%s|%s", a.WatchID, a.Kind, a.Period)
	if m.sent[k] {
		return false
	}
	m.sent[k] = true
	if a.Kind == "changed" {
		m.last[a.WatchID] = strings.SplitN(a.Period, "@", 2)[0]
	}
	return true
}

// Chrome is the date reminders count down to for a self-check result.
var Chrome = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

// DueBy is the reminder date for a verdict: a week before the Chrome
// deadline for anything that is not a pass, so there is time to act; none
// for a pass.
func DueBy(verdict string) *time.Time {
	if verdict == "" || verdict == "pass" {
		return nil
	}
	d := Chrome.AddDate(0, 0, -7)
	return &d
}
