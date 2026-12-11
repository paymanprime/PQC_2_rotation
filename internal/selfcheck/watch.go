package selfcheck

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/guard"
)

// Watch states returned by WatchStore.Create.
const (
	WatchNew         = "new"         // created by this request
	WatchUnconfirmed = "unconfirmed" // asked for before and never confirmed, or stopped and now asked for again
	WatchConfirmed   = "confirmed"   // already active
)

// ErrNoWatch is returned for a watch that no longer exists (purged).
var ErrNoWatch = errors.New("no such alert request")

// WatchStore keeps visitors' alert requests (PostgreSQL in production).
type WatchStore interface {
	// Create records a request for alerts about host at email, or finds the
	// existing one, and says which. A stopped watch asked for again starts
	// over as unconfirmed.
	Create(ctx context.Context, email, host string, now time.Time) (id int64, state string, err error)
	// Host returns the name a watch is about, for the confirmation page.
	Host(ctx context.Context, id int64) (string, error)
	Confirm(ctx context.Context, id int64, now time.Time) error
	Unsubscribe(ctx context.Context, id int64, now time.Time) error
	// UnsubscribeAll stops every watch of the address that owns id.
	UnsubscribeAll(ctx context.Context, id int64, now time.Time) error
}

// Watching holds what the alert endpoints need; nil disables them.
type Watching struct {
	Store    WatchStore
	Mail     alerts.Mailer // the outbox: the self-check has no credentials to send mail itself
	Links    alerts.Links
	PerEmail Allower // one confirmation message per address per day
	Global   Allower // confirmation messages per hour from the whole service
}

// sameOrigin rejects form posts from other sites: without it, any page
// could make visitors' browsers ask us to e-mail arbitrary addresses. A
// request with neither Origin nor Referer is refused too.
func sameOrigin(r *http.Request, base string) bool {
	b, err := url.Parse(base)
	if err != nil {
		return false
	}
	for _, h := range []string{r.Header.Get("Origin"), r.Header.Get("Referer")} {
		if h == "" {
			continue
		}
		u, err := url.Parse(h)
		return err == nil && u.Scheme == b.Scheme && u.Host == b.Host
	}
	return false
}

// validEmail returns the address in canonical (lower-case) form, or "".
func validEmail(s string) string {
	s = strings.TrimSpace(s)
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s || len(s) > 254 {
		return ""
	}
	at := strings.LastIndex(a.Address, "@")
	if at < 1 || !strings.Contains(a.Address[at+1:], ".") {
		return ""
	}
	return strings.ToLower(a.Address)
}

// The answer to every acceptable sign-up, whether or not a message was
// sent, so the form cannot be used to learn who is watching what.
const signupDone = "If that address can receive mail, a confirmation link is on its way. Nothing else is sent until the link is used, and no more than one confirmation a day goes to any address."

func (s *Server) watch(w http.ResponseWriter, r *http.Request) {
	if s.Watch == nil {
		s.renderError(w, r, http.StatusNotFound, "there is nothing at this address")
		return
	}
	if !sameOrigin(r, s.Watch.Links.BaseURL) {
		s.Log.Info("refused", "reason", "cross-site sign-up")
		s.notice(w, http.StatusForbidden, Notice{Title: "Not sent", Text: "Requests for alerts must come from the form on this site."})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := r.ParseForm(); err != nil {
		s.notice(w, http.StatusBadRequest, Notice{Title: "Not sent", Text: "The form was too large."})
		return
	}
	email := validEmail(r.PostForm.Get("email"))
	if email == "" {
		s.notice(w, http.StatusBadRequest, Notice{Title: "Not sent", Text: "Enter a single e-mail address, such as ops@example.com."})
		return
	}
	host, err := guard.NormalizeHost(r.PostForm.Get("host"))
	if err != nil {
		s.notice(w, http.StatusBadRequest, Notice{Title: "Not sent", Text: sentence(err.Error())})
		return
	}
	if s.optedOut(host) {
		s.notice(w, http.StatusForbidden, Notice{Title: "Not sent", Text: "The owner of this name has asked not to be checked."})
		return
	}
	if ok, wait := s.PerClient.Allow(s.clientAddr(r)); !ok {
		s.tooMany(w, r, wait, "too many requests from your address; please wait a minute")
		return
	}
	now := s.Now()
	id, state, err := s.Watch.Store.Create(r.Context(), email, host, now)
	if err != nil {
		s.Log.Error("watch", "err", err.Error())
		s.notice(w, http.StatusServiceUnavailable, Notice{Title: "Not saved", Text: "The request could not be saved. Please try again later."})
		return
	}
	// A new request, or one never confirmed (the first message may have
	// gone astray), gets a confirmation, within the per-address and
	// service-wide limits. An active watch gets nothing.
	send := state == WatchNew || state == WatchUnconfirmed
	if send {
		if ok, _ := s.Watch.PerEmail.Allow(email); !ok {
			send = false
		} else if ok, _ := s.Watch.Global.Allow("confirm"); !ok {
			send = false
			s.Log.Warn("limited", "reason", "confirmations", "watch", id)
		}
	}
	if send {
		stop := s.Watch.Links.Unsubscribe(id, now)
		body := fmt.Sprintf("Someone, probably you, asked at %s for e-mail about %s: when its result changes, and reminders before %s while it is not passing.\n\nTo confirm, open this link:\n%s\n\nIf it was not you, ignore this message; nothing more will be sent, and the request is deleted in 7 days.\nTo stop alerts at any time:\n%s\n",
			s.Watch.Links.BaseURL, host, s.Web.Site.RemindBy().Format("2 January 2006"), s.Watch.Links.Confirm(id, now), stop)
		if err := s.Watch.Mail.Send(r.Context(), alerts.Message{To: email, Subject: "Confirm alerts for " + host, Body: body}); err != nil {
			s.Log.Error("outbox", "watch", id, "err", err.Error())
		} else {
			s.Log.Info("watch", "watch", id, "state", state, "confirmation", true) // the watch number, never the address
		}
	}
	s.notice(w, http.StatusOK, Notice{Title: "Check your inbox", Text: signupDone})
}

// linkPage shows what a confirmation or unsubscribe link will do, with a
// button to do it. Following the link does nothing by itself, because mail
// scanners fetch links in messages before their recipients do.
func (s *Server) linkPage(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Watch == nil {
			s.renderError(w, r, http.StatusNotFound, "there is nothing at this address")
			return
		}
		tok := r.URL.Query().Get("t")
		id, purpose, ok := s.token(action, tok)
		if !ok {
			s.notice(w, http.StatusBadRequest, Notice{Title: "Link not valid", Text: "This link is not valid or has expired. Ask for alerts again from a result page."})
			return
		}
		host, err := s.Watch.Store.Host(r.Context(), id)
		switch {
		case errors.Is(err, ErrNoWatch):
			s.notice(w, http.StatusNotFound, Notice{Title: "Link not valid", Text: "This request no longer exists; unconfirmed requests are deleted after 7 days."})
			return
		case err != nil:
			s.Log.Error("watch", "err", err.Error())
			s.notice(w, http.StatusServiceUnavailable, Notice{Title: "Try again later", Text: "The request could not be read. Please try again later."})
			return
		}
		n := Notice{Action: action, Token: tok, Host: host}
		switch purpose {
		case alerts.PurposeConfirm:
			n.Title, n.Text = "Confirm alerts", fmt.Sprintf("Confirm that you want e-mail about %s: when its result changes, and reminders before %s while it is not passing.", host, s.Web.Site.RemindBy().Format("2 January 2006"))
		case alerts.PurposeUnsubscribe:
			n.Title, n.Text = "Stop alerts", fmt.Sprintf("Stop all e-mail about %s to this address.", host)
		default:
			n.Title, n.Text, n.Host = "Stop all alerts", "Stop all e-mail from this service to this address, for every name.", ""
		}
		s.notice(w, http.StatusOK, n)
	}
}

// linkApply acts on a link: the button on our own page, or a mail
// provider's one-click unsubscribe (RFC 8058), which posts to the URL in
// the List-Unsubscribe header with the token in its query string. The
// token is the only credential; no origin check applies.
func (s *Server) linkApply(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Watch == nil {
			s.renderError(w, r, http.StatusNotFound, "there is nothing at this address")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		_ = r.ParseForm()
		tok := r.PostForm.Get("t")
		if tok == "" {
			tok = r.URL.Query().Get("t")
		}
		id, purpose, ok := s.token(action, tok)
		if !ok {
			s.notice(w, http.StatusBadRequest, Notice{Title: "Link not valid", Text: "This link is not valid or has expired."})
			return
		}
		now := s.Now()
		var err error
		var n Notice
		switch purpose {
		case alerts.PurposeConfirm:
			err = s.Watch.Store.Confirm(r.Context(), id, now)
			n = Notice{Title: "Alerts confirmed", Text: "You will get e-mail when this name's result changes, and reminders while it is not passing. Every message has a link to stop."}
		case alerts.PurposeUnsubscribe:
			err = s.Watch.Store.Unsubscribe(r.Context(), id, now)
			n = Notice{Title: "Alerts stopped", Text: "No more e-mail will be sent about this name. Your address is deleted from our records in 30 days."}
		default:
			err = s.Watch.Store.UnsubscribeAll(r.Context(), id, now)
			n = Notice{Title: "All alerts stopped", Text: "No more e-mail will be sent to this address. It is deleted from our records in 30 days."}
		}
		switch {
		case errors.Is(err, ErrNoWatch):
			s.notice(w, http.StatusNotFound, Notice{Title: "Link not valid", Text: "This request no longer exists; unconfirmed requests are deleted after 7 days."})
			return
		case err != nil:
			s.Log.Error("watch", "watch", id, "err", err.Error())
			s.notice(w, http.StatusServiceUnavailable, Notice{Title: "Try again later", Text: "The change could not be saved. Please try again later."})
			return
		}
		s.Log.Info("watch", "watch", id, "action", purpose)
		if purpose != alerts.PurposeUnsubscribeAll {
			if host, err := s.Watch.Store.Host(r.Context(), id); err == nil {
				n.Text = strings.Replace(n.Text, "this name", host, 1)
			}
		}
		s.notice(w, http.StatusOK, n)
	}
}

// token checks a link's token for the endpoint it arrived at: /confirm
// takes confirmation tokens, /unsubscribe either kind of unsubscribe token.
func (s *Server) token(action, tok string) (int64, string, bool) {
	purposes := []string{alerts.PurposeConfirm}
	if action == "unsubscribe" {
		purposes = []string{alerts.PurposeUnsubscribe, alerts.PurposeUnsubscribeAll}
	}
	for _, p := range purposes {
		if id, err := alerts.Check(s.Watch.Links.Key, p, tok, s.Now()); err == nil {
			return id, p, true
		}
	}
	return 0, "", false
}

func (s *Server) notice(w http.ResponseWriter, code int, n Notice) {
	s.Web.Render(w, s.Log, code, "notice", PageData{Notice: n})
}

// MemWatches is a WatchStore in memory, for tests and local runs.
type MemWatches struct {
	mu    sync.Mutex
	next  int64
	ids   map[string]int64
	rows  map[int64]*memWatch
	Mails []alerts.Message // when used as the Mailer too
}

type memWatch struct {
	email, host       string
	confirmed, closed bool
}

func NewMemWatches() *MemWatches {
	return &MemWatches{ids: map[string]int64{}, rows: map[int64]*memWatch{}}
}

func (m *MemWatches) Create(_ context.Context, email, host string, _ time.Time) (int64, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.ids[email+"|"+host]; ok {
		w := m.rows[id]
		if w.closed {
			w.closed, w.confirmed = false, false
		}
		if w.confirmed {
			return id, WatchConfirmed, nil
		}
		return id, WatchUnconfirmed, nil
	}
	m.next++
	m.ids[email+"|"+host] = m.next
	m.rows[m.next] = &memWatch{email: email, host: host}
	return m.next, WatchNew, nil
}

func (m *MemWatches) get(id int64) (*memWatch, error) {
	w, ok := m.rows[id]
	if !ok {
		return nil, ErrNoWatch
	}
	return w, nil
}

func (m *MemWatches) Host(_ context.Context, id int64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, err := m.get(id)
	if err != nil {
		return "", err
	}
	return w.host, nil
}

func (m *MemWatches) Confirm(_ context.Context, id int64, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, err := m.get(id)
	if err == nil && !w.closed {
		w.confirmed = true
	}
	return err
}

func (m *MemWatches) Unsubscribe(_ context.Context, id int64, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, err := m.get(id)
	if err == nil {
		w.closed = true
	}
	return err
}

func (m *MemWatches) UnsubscribeAll(_ context.Context, id int64, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, err := m.get(id)
	if err != nil {
		return err
	}
	for _, x := range m.rows {
		if x.email == w.email {
			x.closed = true
		}
	}
	return nil
}

// State reports a watch's state, for tests.
func (m *MemWatches) State(id int64) (confirmed, closed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.rows[id]
	return w.confirmed, w.closed
}

func (m *MemWatches) Send(_ context.Context, msg alerts.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Mails = append(m.Mails, msg)
	return nil
}
