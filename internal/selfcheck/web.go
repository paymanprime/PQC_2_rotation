package selfcheck

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

//go:embed web/templates/*.html web/static/*
var webFS embed.FS

// Site is what every page needs to know about the deployment.
type Site struct {
	Name       string
	Deadline   time.Time
	EgressIPs  []netip.Addr
	EgressName string
	EgressV6   netip.Prefix // where IPv6 probes come from; invalid when IPv6 is off
	IPv6       bool         // IPv6 addresses are probed
	Alerts     bool         // alert sign-up is available (a database is configured)
	AbuseEmail string
	CacheTTL   time.Duration
	RootStore  string // "Chrome Root Store version 45"
}

// RemindBy is the date alert reminders count down to: a week before the
// deadline, because the self-check sees the served chain but not how the
// certificate is renewed, and a replacement needs time to deploy.
func (s Site) RemindBy() time.Time { return s.Deadline.AddDate(0, 0, -RemindMargin) }

// RemindMargin is the days between the reminders' due date and the deadline.
const RemindMargin = 7

// PageData is what one page is rendered from.
type PageData struct {
	Site    Site
	Input   string        // the hostname as typed, refilled into the form
	Message string        // why a check was refused
	Report  *check.Report // a result, or nil
	Cached  bool          // the result was served from the cache or shared with another visitor
	Notice  Notice        // the notice page
}

// Notice is a short page: the outcome of a sign-up, or a confirmation or
// unsubscribe link with the button that acts on it.
type Notice struct {
	Title  string
	Text   string
	Host   string
	Action string // "confirm" or "unsubscribe": show a button that posts Token there
	Token  string
}

// Web holds the parsed templates and the static files.
type Web struct {
	Site   Site
	pages  map[string]*template.Template
	static http.Handler
}

// VerdictInfo is the text the result page shows for a verdict (Table 5 of
// the Stage 0 plan).
type VerdictInfo struct {
	Title, Meaning, Action, Class string
}

var verdicts = map[string]VerdictInfo{
	"pass": {"Pass", "Chrome will accept this chain after the deadline.",
		"Nothing to do now. Check again after any certificate change.", "pass"},
	"pass-with-warning": {"Pass, with a warning",
		"A compliant path exists, but the server also sends a certificate that forms a path through a P-256 CA key, and Chrome does not publish which path it will choose.",
		"Remove the extra certificate (usually an old cross-certificate) so that only the compliant path is served.", "warn"},
	"at-risk": {"At risk",
		"A compliant path exists only through an intermediate certificate the server does not send.",
		"Serve the compliant intermediate certificate explicitly.", "warn"},
	"incomplete": {"Incomplete",
		"The check cannot reach a Chrome root from the certificates the server sends.",
		"Serve the full chain, then check again.", "unknown"},
	"fail": {"Fail",
		"No compliant path: Chrome will reject this site's certificate chain after the deadline.",
		"Get a certificate from a chain with no P-256 CA key (P-384 or RSA 3072-bit or larger are the recommended CA keys) before your last renewal ahead of the deadline.", "fail"},
	"not-valid-now": {"Not valid now",
		"The chain already fails validation today, for a reason unrelated to the deadline.",
		"Fix that first, then check again.", "fail"},
}

// limitations is what the check cannot know (Section 3.4 of the Stage 0
// plan). The result page shows every item under every result; the IPv6 item
// only while IPv6 addresses are not probed.
func limitations(s Site) []string {
	var out []string
	for _, l := range Limitations {
		if strings.HasPrefix(l, "IPv6 front ends") && s.IPv6 {
			continue
		}
		out = append(out, l)
	}
	return out
}

// Limitations is the full list.
var Limitations = []string{
	"Path choice: which path Chrome builds when the served certificates form several. This is why the pass-with-warning and at-risk verdicts exist.",
	"Fetched intermediates: whether a visitor's Chrome fetches a missing intermediate, or already has one cached.",
	"Changes before the deadline: revocations and root store changes between now and then. At least one CA plans to revoke its P-256 intermediates shortly before the date.",
	"Root constraints: constraints the root store attaches to some roots, such as dates for certificate transparency, are not evaluated.",
	"IPv6 front ends: whether the site's IPv6 addresses serve a different chain. Only IPv4 addresses are probed in this version.",
	"Other browsers: only Chrome and Edge, which follow the same date, are covered.",
}

func NewWeb(site Site) (*Web, error) {
	funcs := template.FuncMap{
		"date":     func(t time.Time) string { return t.UTC().Format("2 January 2006") },
		"datetime": func(t time.Time) string { return t.UTC().Format("2 January 2006, 15:04 UTC") },
		"verdict": func(name string) *VerdictInfo {
			if v, ok := verdicts[name]; ok {
				return &v
			}
			return nil
		},
		"tlsver": tlsVersion,
		"anyP256": func(path []chain.CA) bool {
			for _, c := range path {
				if c.P256 {
					return true
				}
			}
			return false
		},
		"add":         func(a, b int) int { return a + b },
		"limitations": limitations,
		"handshake":   handshakeText,
		"minutes":     func(d time.Duration) int { return int(d.Minutes()) },
		"sentence":    sentence,
	}
	base, err := template.New("layout.html").Funcs(funcs).ParseFS(webFS, "web/templates/layout.html")
	if err != nil {
		return nil, err
	}
	w := &Web{Site: site, pages: map[string]*template.Template{}}
	for _, name := range []string{"home", "result", "probes", "privacy", "notice"} {
		t, err := template.Must(base.Clone()).ParseFS(webFS, "web/templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", name, err)
		}
		w.pages[name] = t
	}
	static, err := fs.Sub(webFS, "web/static")
	if err != nil {
		return nil, err
	}
	fileServer := http.StripPrefix("/static/", http.FileServerFS(static))
	w.static = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(rw, r)
	})
	return w, nil
}

// Static serves /static/.
func (w *Web) Static() http.Handler { return w.static }

// Render executes a page into a buffer first, so that a template error
// produces a clean 500 rather than half a page.
func (w *Web) Render(rw http.ResponseWriter, log *slog.Logger, code int, name string, d PageData) {
	d.Site = w.Site
	var buf bytes.Buffer
	if err := w.pages[name].ExecuteTemplate(&buf, "layout.html", d); err != nil {
		log.Error("render", "page", name, "err", err.Error())
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(code)
	_, _ = buf.WriteTo(rw)
}

func tlsVersion(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04x", v)
}

// sentence turns an error or reason fragment ("no such host") into a
// sentence ("No such host.").
func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if c := s[0]; c >= 'a' && c <= 'z' {
		s = string(c-'a'+'A') + s[1:]
	}
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "!") {
		s += "."
	}
	return s
}

// handshakeText summarises one handshake for the result table.
func handshakeText(r probe.Result) string {
	if r.ErrKind != "" {
		return "failed: " + r.ErrKind
	}
	s := r.GroupName
	if s == "" {
		s = "completed"
	}
	if r.HRR {
		s += ", after a retry request"
	}
	return s
}
