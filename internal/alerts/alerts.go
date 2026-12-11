// Package alerts sends the e-mails a self-check visitor asked for: a
// confirmation (double opt-in), a message when a watched name's verdict
// changes, and reminders before the deadline while it is not passing. Every
// message is recorded under a unique key before it is sent, so a restart,
// a retry or a second scheduler never sends it twice.
package alerts

import (
	"context"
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

// Link purposes. A token made for one is refused for the others.
const (
	PurposeConfirm        = "confirm"
	PurposeUnsubscribe    = "unsubscribe"     // one watch
	PurposeUnsubscribeAll = "unsubscribe-all" // every watch of the address that owns this one
)

// How long links stay valid. A confirmation link expires with the
// unconfirmed watch it confirms (deleted after 7 days); an unsubscribe link
// must outlive the season it may be used in.
const (
	ConfirmValid     = 7 * 24 * time.Hour
	UnsubscribeValid = 400 * 24 * time.Hour
)

// Links makes the links that e-mail carries.
type Links struct {
	Key     []byte
	BaseURL string // https://check.example.com
}

func (l Links) Confirm(id int64, now time.Time) string {
	return l.BaseURL + "/confirm?t=" + Token(l.Key, PurposeConfirm, id, now.Add(ConfirmValid))
}

func (l Links) Unsubscribe(id int64, now time.Time) string {
	return l.BaseURL + "/unsubscribe?t=" + Token(l.Key, PurposeUnsubscribe, id, now.Add(UnsubscribeValid))
}

func (l Links) UnsubscribeAll(id int64, now time.Time) string {
	return l.BaseURL + "/unsubscribe?t=" + Token(l.Key, PurposeUnsubscribeAll, id, now.Add(UnsubscribeValid))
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
	Watches(ctx context.Context) ([]Watch, error) // confirmed and not unsubscribed
	Latest(ctx context.Context, host string) (Result, bool, error)
	Notified(ctx context.Context, watch int64) (verdict string, ok bool, err error) // verdict in the last "changed" message
	// Record inserts the alert's key and reports whether it was new; only a
	// new key may be sent.
	Record(ctx context.Context, a Alert, at time.Time) (bool, error)
}

// Message is one e-mail.
type Message struct {
	To, Subject, Body string
	// Unsubscribe is the one-click unsubscribe URL (RFC 8058) for the
	// List-Unsubscribe header, or empty for none.
	Unsubscribe string
}

// Mailer sends a message: the outbox table from the self-check, SES from
// the alerts service.
type Mailer interface {
	Send(ctx context.Context, m Message) error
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
// address with everything new for it. A failure for one address does not
// stop the others; the errors are returned together.
func Run(ctx context.Context, s Store, m Mailer, links Links, now time.Time) (sent int, err error) {
	watches, err := s.Watches(ctx)
	if err != nil {
		return 0, err
	}
	var errs []error
	byEmail := map[string][]Alert{}
	for _, w := range watches {
		r, ok, err := s.Latest(ctx, w.Host)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok {
			continue
		}
		v, has, err := s.Notified(ctx, w.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !has {
			// First result after confirmation: the confirmation page
			// already showed it, so it becomes the baseline silently.
			if _, err := s.Record(ctx, Alert{WatchID: w.ID, Kind: "changed", Period: r.Verdict + "@baseline"}, now); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		for _, a := range Due(w, r, v, has, now) {
			isNew, err := s.Record(ctx, a, now)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if isNew {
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
		if err := m.Send(ctx, Compose(e, byEmail[e], links, now)); err != nil {
			errs = append(errs, fmt.Errorf("send to watch %d: %w", byEmail[e][0].WatchID, err)) // never log the address
			continue
		}
		sent++
	}
	return sent, errors.Join(errs...)
}

// Compose writes the message for one address: each alert with a link that
// stops alerts for its name, and a header that stops them all.
func Compose(email string, as []Alert, links Links, now time.Time) Message {
	var b strings.Builder
	first := as[0].WatchID
	seen := map[int64]bool{}
	for _, a := range as {
		fmt.Fprintf(&b, "- %s\n", a.Text)
		if a.WatchID < first {
			first = a.WatchID
		}
	}
	b.WriteString("\nStop alerts for one name:\n")
	for _, a := range as {
		if !seen[a.WatchID] {
			seen[a.WatchID] = true
			fmt.Fprintf(&b, "  %s: %s\n", a.Host, links.Unsubscribe(a.WatchID, now))
		}
	}
	fmt.Fprintf(&b, "\nYou asked for these alerts at %s and confirmed the request. To stop every alert to this address: %s\n",
		links.BaseURL, links.UnsubscribeAll(first, now))
	return Message{To: email, Subject: "Chrome P-256 deadline: update on your names", Body: b.String(),
		Unsubscribe: links.UnsubscribeAll(first, now)}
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

func (m *Memory) Watches(context.Context) ([]Watch, error) {
	var out []Watch
	for _, w := range m.W {
		if w.Confirmed && !w.Unsubscribed {
			out = append(out, w)
		}
	}
	return out, nil
}

func (m *Memory) Latest(_ context.Context, h string) (Result, bool, error) {
	r, ok := m.Results[h]
	return r, ok, nil
}

func (m *Memory) Notified(_ context.Context, id int64) (string, bool, error) {
	v, ok := m.last[id]
	return v, ok, nil
}

func (m *Memory) Record(_ context.Context, a Alert, _ time.Time) (bool, error) {
	k := fmt.Sprintf("%d|%s|%s", a.WatchID, a.Kind, a.Period)
	if m.sent[k] {
		return false, nil
	}
	m.sent[k] = true
	if a.Kind == "changed" {
		m.last[a.WatchID] = strings.SplitN(a.Period, "@", 2)[0]
	}
	return true, nil
}

// DueBy is the reminder date for a self-check verdict: margin days before
// the deadline for anything that is not a pass, so there is time to act;
// none for a pass.
func DueBy(verdict string, deadline time.Time, margin int) *time.Time {
	if verdict == "" || verdict == "pass" {
		return nil
	}
	d := deadline.AddDate(0, 0, -margin)
	return &d
}
