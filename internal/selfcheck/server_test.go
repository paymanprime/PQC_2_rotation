package selfcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/limit"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

type fake struct {
	calls atomic.Int32
	delay time.Duration
	rep   func(host string) check.Report
}

func (f *fake) Check(_ context.Context, host string) check.Report {
	f.calls.Add(1)
	time.Sleep(f.delay)
	if f.rep != nil {
		return f.rep(host)
	}
	return check.Report{Host: host, CheckedAt: time.Now(), Verdict: "fail", PQ: "yes"}
}

func testWeb(t testing.TB) *Web {
	t.Helper()
	w, err := NewWeb(Site{
		Name: "Test check", Deadline: DefaultDeadline, CacheTTL: 5 * time.Minute,
		EgressIPs: []netip.Addr{netip.MustParseAddr("203.0.113.7")}, EgressName: "probe.check.example.org",
		AbuseEmail: "abuse@example.org", RootStore: "Chrome Root Store version 45",
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func newServer(t testing.TB, f *fake, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		Checker: f, PerClient: limit.New(10, 3, 1000), PerHost: limit.New(2, 2, 1000),
		Inflight: make(chan struct{}, 4), CheckTime: time.Second, CacheTTL: time.Minute,
		TrustXFF: true, Log: log, Web: testWeb(t), Now: time.Now,
	}
}

func get(h http.Handler, path, xff string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestHeadersAndEscaping(t *testing.T) {
	h := newServer(t, &fake{}, nil).Routes()
	w := get(h, "/", "")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") ||
		w.Header().Get("Referrer-Policy") != "same-origin" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", w.Header())
	}
	if !strings.Contains(w.Body.String(), "15 March 2027") {
		t.Fatal("home page does not show the deadline")
	}
	w = get(h, "/check?host=%3Cscript%3E.example.com", "")
	if w.Code != 400 || strings.Contains(w.Body.String(), "<script>") {
		t.Fatalf("bad input: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "&lt;script&gt;") {
		t.Fatal("the refused input is not refilled, escaped, into the form")
	}
}

func TestPagesAndStatic(t *testing.T) {
	h := newServer(t, &fake{}, nil).Routes()
	for path, want := range map[string]string{
		"/about-probes":     "203.0.113.7",
		"/privacy":          "never joined",
		"/robots.txt":       "Disallow: /api/",
		"/static/style.css": ".verdict",
		"/healthz":          "ok",
	} {
		w := get(h, path, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d, missing %q", path, w.Code, want)
		}
	}
	if ct := get(h, "/static/style.css", "").Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Errorf("style.css served as %q", ct)
	}
	if w := get(h, "/about-probes", ""); !strings.Contains(w.Body.String(), "probe.check.example.org") || !strings.Contains(w.Body.String(), "abuse@example.org") {
		t.Error("about page lacks the reverse name or the abuse address")
	}
	if w := get(h, "/no/such/page", ""); w.Code != 404 {
		t.Errorf("unknown path: %d", w.Code)
	}
	if w := get(h, "/api/v0/check", ""); w.Code != 400 || !strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("API without host: %d %s", w.Code, w.Body)
	}
}

// Every verdict, and a check that found no chain at all, renders a whole
// page that names the verdict and lists what the check cannot know.
func TestResultPages(t *testing.T) {
	ca := chain.CA{Subject: "CN=Issuing CA", Key: "ECDSA P-256", P256: true, NotAfter: time.Now().AddDate(2, 0, 0)}
	root := chain.CA{Subject: "CN=Root", Key: "ECDSA P-384", Anchor: true, NotAfter: time.Now().AddDate(10, 0, 0)}
	for name, info := range verdicts {
		f := &fake{rep: func(host string) check.Report {
			a := chain.Analysis{VerdictName: name, Reason: "because", LeafSubject: "CN=" + host, LeafKey: "ECDSA P-256",
				LeafNotAfter: time.Now().AddDate(0, 3, 0), EvaluatedAt: DefaultDeadline}
			if name == "pass" || name == "fail" || name == "pass-with-warning" {
				a.ServedPaths = [][]chain.CA{{ca, root}}
			}
			if name == "at-risk" || name == "pass-with-warning" {
				a.CompliantPath = []chain.CA{root}
			}
			return check.Report{Host: host, CheckedAt: time.Now(), Verdict: name, PQ: "no", Chains: []chain.Analysis{a},
				Deadline: DefaultDeadline, RootStore: "Chrome Root Store version 45",
				Results: []probe.Result{{Offer: "browser", Addr: netip.MustParseAddrPort("192.0.2.1:443"), Group: probe.GroupX25519, GroupName: "X25519", Version: 0x0304}}}
		}}
		h := newServer(t, f, nil).Routes()
		w := get(h, "/check?host=example.com", "192.0.2.50")
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, info.Title) || !strings.Contains(body, "What this check cannot know") ||
			!strings.Contains(body, "</html>") {
			t.Errorf("%s: %d, title %q present %v", name, w.Code, info.Title, strings.Contains(body, info.Title))
		}
		if strings.Contains(body, "(affected)") != (name == "pass" || name == "fail" || name == "pass-with-warning") {
			t.Errorf("%s: P-256 CA not marked as affected", name)
		}
	}
	f := &fake{rep: func(host string) check.Report {
		return check.Report{Host: host, CheckedAt: time.Now(), PQ: "unknown", Problem: "the name did not resolve: no such host"}
	}}
	w := get(newServer(t, f, nil).Routes(), "/check?host=nothing.example.com", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "No result") || !strings.Contains(w.Body.String(), "no such host") {
		t.Fatalf("problem-only report: %d", w.Code)
	}
}

func TestCacheAndLimits(t *testing.T) {
	f := &fake{}
	h := newServer(t, f, nil).Routes()
	for i := 0; i < 3; i++ {
		if w := get(h, "/api/v0/check?host=Example.com", "203.0.113.5"); w.Code != 200 {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	if f.calls.Load() != 1 {
		t.Fatalf("cache missed: %d probes for one name", f.calls.Load())
	}
	// The client burst is 3; the fourth request from the same address is refused.
	w := get(h, "/api/v0/check?host=example.com", "203.0.113.5")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("limit: %d", w.Code)
	}
	// A spoofed left-hand X-Forwarded-For entry does not change the key.
	if w := get(h, "/api/v0/check?host=example.com", "198.51.100.1, 203.0.113.5"); w.Code != 429 {
		t.Fatalf("spoofed XFF bypassed the limit: %d", w.Code)
	}
	var rep check.Report
	w = get(h, "/api/v0/check?host=example.org", "192.0.2.10")
	json.NewDecoder(w.Body).Decode(&rep)
	if rep.Host != "example.org" || rep.Verdict != "fail" {
		t.Fatalf("json: %+v", rep)
	}
}

func TestCacheDisabled(t *testing.T) {
	f := &fake{}
	s := newServer(t, f, nil)
	s.CacheTTL = 0
	s.PerHost = limit.New(100, 100, 1000)
	h := s.Routes()
	for i := 0; i < 3; i++ {
		get(h, "/api/v0/check?host=example.com", "192.0.2.1")
	}
	if f.calls.Load() != 3 {
		t.Fatalf("with CACHE_TTL=0 every request is a fresh check: %d", f.calls.Load())
	}
	// Concurrent requests for one name are not shared either: the load test
	// must cost what it says.
	f.delay = 100 * time.Millisecond
	s.PerClient = limit.New(1000, 1000, 1000)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); get(h, "/api/v0/check?host=example.com", "192.0.2.1") }()
	}
	wg.Wait()
	if f.calls.Load() != 7 {
		t.Fatalf("concurrent requests with CACHE_TTL=0: %d checks, want 7", f.calls.Load())
	}
}

func TestOptOut(t *testing.T) {
	f := &fake{}
	s := newServer(t, f, nil)
	s.OptOut = []string{"example.net"}
	h := s.Routes()
	for _, host := range []string{"example.net", "www.example.net"} {
		if w := get(h, "/api/v0/check?host="+host, "192.0.2.1"); w.Code != 403 {
			t.Fatalf("%s: %d", host, w.Code)
		}
	}
	if w := get(h, "/api/v0/check?host=notexample.net", "192.0.2.1"); w.Code != 200 {
		t.Fatalf("suffix match too broad: %d", w.Code)
	}
	if f.calls.Load() != 1 {
		t.Fatalf("opted-out names were probed: %d", f.calls.Load())
	}
	// The list in the database: loaded, consulted from memory, and kept if
	// a reload fails.
	fail := false
	s.OptOutDB = &OptOutList{Load: func(context.Context) ([]string, error) {
		if fail {
			return nil, io.ErrUnexpectedEOF
		}
		return []string{"shop.example.org"}, nil
	}}
	if err := s.OptOutDB.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail = true
	if err := s.OptOutDB.Reload(context.Background()); err == nil {
		t.Fatal("failed reload reported success")
	}
	if w := get(h, "/api/v0/check?host=a.shop.example.org", "192.0.2.1"); w.Code != 403 {
		t.Fatalf("database opt-out not applied after a failed reload: %d", w.Code)
	}
	if w := get(s.InternalRoutes(), "/internal/v1/check?host=shop.example.org", ""); w.Code != 403 {
		t.Fatalf("internal API ignores opt-outs: %d", w.Code)
	}
}

// Many visitors asking for the same name at once cause one check, and none
// of them is refused by the name's own limit.
func TestConcurrentSameName(t *testing.T) {
	f := &fake{delay: 150 * time.Millisecond}
	s := newServer(t, f, nil)
	s.PerClient = limit.New(1000, 1000, 1000)
	h := s.Routes()
	var wg sync.WaitGroup
	codes := make([]int, 10)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = get(h, "/api/v0/check?host=popular.example.com", "192.0.2.1").Code
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("%d checks for one name", n)
	}
}

func TestBusy(t *testing.T) {
	f := &fake{}
	s := newServer(t, f, nil)
	s.Inflight = make(chan struct{}, 1)
	s.Inflight <- struct{}{} // every slot taken
	start := time.Now()
	w := get(s.Routes(), "/api/v0/check?host=example.com", "192.0.2.1")
	if w.Code != 429 || time.Since(start) < 2*time.Second || f.calls.Load() != 0 {
		t.Fatalf("busy: %d after %v, %d checks", w.Code, time.Since(start), f.calls.Load())
	}
}

// The log line for a check carries the fields the probe-error alarm reads,
// and never the client's address.
func TestCheckLog(t *testing.T) {
	var buf bytes.Buffer
	f := &fake{rep: func(host string) check.Report {
		return check.Report{Host: host, CheckedAt: time.Now(), Verdict: "pass", PQ: "yes", Results: []probe.Result{
			{Offer: "browser"}, {Offer: "classical"}, {Offer: "cnsa", ErrKind: "tls-alert"},
			{Offer: "browser", ErrKind: "timeout"}, {Offer: "classical", ErrKind: "timeout"}, {Offer: "cnsa", ErrKind: "rate-limited"},
		}}
	}}
	h := newServer(t, f, slog.New(slog.NewJSONHandler(&buf, nil))).Routes()
	get(h, "/api/v0/check?host=example.com", "198.51.100.77")
	var line map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "check" {
			line = m
		}
	}
	if line == nil {
		t.Fatalf("no check line in %s", buf.String())
	}
	if line["handshakes"] != 6.0 || line["handshake_errors"] != 4.0 || line["handshake_network_errors"] != 2.0 {
		t.Fatalf("counts: %v", line)
	}
	if strings.Contains(buf.String(), "198.51.100.77") {
		t.Fatal("the client address was logged")
	}
}

func TestReportJSONFields(t *testing.T) {
	// The Stage 1 command-line tool and the smoke test read these names.
	b, _ := json.Marshal(check.Report{Verdict: "pass", PQ: "yes", Deadline: DefaultDeadline})
	for _, k := range []string{`"verdict":"pass"`, `"post_quantum":"yes"`, `"deadline":"2027-03-15T00:00:00Z"`} {
		if !bytes.Contains(b, []byte(k)) {
			t.Errorf("JSON lacks %s: %s", k, b)
		}
	}
}

func TestSentence(t *testing.T) {
	for in, want := range map[string]string{"no such host": "No such host.", "Done.": "Done.", "": "", " ok? ": "Ok?"} {
		if got := sentence(in); got != want {
			t.Errorf("sentence(%q) = %q, want %q", in, got, want)
		}
	}
}

// The uptime health check matches "verdict":"pass" within the first 5,120
// bytes of the JSON, so the verdict must come early however long the rest is.
func TestVerdictEarlyInJSON(t *testing.T) {
	rep := check.Report{Host: "check.example.org", Verdict: "pass", PQ: "yes"}
	for i := 0; i < 6; i++ {
		rep.Results = append(rep.Results, probe.Result{Offer: "browser", Err: strings.Repeat("x", 2000)})
	}
	b, _ := json.Marshal(rep)
	if i := bytes.Index(b, []byte(`"verdict":"pass"`)); i < 0 || i > 200 {
		t.Fatalf("verdict at byte %d of %d", i, len(b))
	}
}

// Sign-up abuse cases (Stage 1 plan, Section 10.2), and the links.
func TestWatchSignup(t *testing.T) {
	s := newServer(t, &fake{}, nil)
	store := NewMemWatches()
	s.Watch = &Watching{Store: store, Mail: store,
		Links:    alerts.Links{Key: []byte("k0123456789abcdef0123456789abcdef"), BaseURL: "https://check.example.com"},
		PerEmail: limit.New(1.0/1440, 1, 1000), Global: limit.New(1000, 1000, 10)}
	s.Web.Site.Alerts = true
	h := s.Routes()
	if w := post(h, "/watch", "https://evil.example", "email=a%40b.example&host=api.example.com"); w.Code != 403 || len(store.Mails) != 0 {
		t.Fatalf("cross-site post: %d", w.Code)
	}
	if w := post(h, "/watch", "", "email=a%40b.example&host=api.example.com"); w.Code != 403 {
		t.Fatalf("post without origin: %d", w.Code)
	}
	if w := post(h, "/watch", "null", "email=a%40b.example&host=api.example.com"); w.Code != 403 {
		t.Fatalf("post with a null origin: %d", w.Code)
	}
	for _, bad := range []string{"not-an-address", "a%40b", "Ops+%3Ca%40b.example%3E", "a%40b.example%2Cc%40d.example"} {
		if w := post(h, "/watch", "https://check.example.com", "email="+bad+"&host=api.example.com"); w.Code != 400 {
			t.Fatalf("bad address %q: %d", bad, w.Code)
		}
	}
	if w := post(h, "/watch", "https://check.example.com", "email=a%40b.example&host=10.0.0.1"); w.Code != 400 {
		t.Fatalf("IP literal: %d", w.Code)
	}
	w := post(h, "/watch", "https://check.example.com", "email=Ops%40B.example&host=API.example.com")
	if w.Code != 200 || len(store.Mails) != 1 || store.Mails[0].To != "ops@b.example" {
		t.Fatalf("signup: %d %v", w.Code, store.Mails)
	}
	// The same request again sends nothing (one confirmation per address
	// per day) and answers exactly the same way.
	w2 := post(h, "/watch", "https://check.example.com", "email=ops%40b.example&host=api.example.com")
	if w2.Code != 200 || len(store.Mails) != 1 || w2.Body.String() != w.Body.String() {
		t.Fatalf("repeat: %d %d", w2.Code, len(store.Mails))
	}
	body := store.Mails[0].Body
	link := func(kind string) string {
		i := strings.Index(body, "/"+kind+"?t=")
		l := body[i+len("/"+kind+"?t="):]
		return l[:strings.IndexAny(l, "\n")]
	}
	tok := link("confirm")
	// Following the link shows a button and changes nothing: mail scanners
	// fetch links before people do.
	if r := get(h, "/confirm?t="+tok, ""); r.Code != 200 || !strings.Contains(r.Body.String(), "api.example.com") {
		t.Fatalf("confirm page: %d", r.Code)
	}
	if c, _ := store.State(1); c {
		t.Fatal("GET confirmed the watch")
	}
	if r := post(h, "/confirm", "", "t="+tok); r.Code != 200 {
		t.Fatalf("confirm: %d", r.Code)
	}
	if c, _ := store.State(1); !c {
		t.Fatal("POST did not confirm the watch")
	}
	if r := post(h, "/unsubscribe", "", "t="+tok); r.Code != 400 {
		t.Fatalf("confirmation token accepted for unsubscribe: %d", r.Code)
	}
	if r := post(h, "/confirm", "", "t="+tok[:len(tok)-2]+"AA"); r.Code != 400 {
		t.Fatalf("altered token: %d", r.Code)
	}
	// One-click unsubscribe (RFC 8058): a mail provider posts to the URL
	// with the token in the query string, from no origin at all.
	stop := link("unsubscribe")
	if r := post(h, "/unsubscribe?t="+stop, "", "List-Unsubscribe=One-Click"); r.Code != 200 {
		t.Fatalf("one-click unsubscribe: %d", r.Code)
	}
	if _, closed := store.State(1); !closed {
		t.Fatal("unsubscribe did not stop the watch")
	}
	// Asking again for a stopped watch starts it over, with a new
	// confirmation once the per-address limit allows.
	if w := post(h, "/watch", "https://check.example.com", "email=ops%40b.example&host=api.example.com"); w.Code != 200 || len(store.Mails) != 1 {
		t.Fatalf("restart within the day: %d, %d messages", w.Code, len(store.Mails))
	}
	if c, closed := store.State(1); c || closed {
		t.Fatal("a stopped watch asked for again is not back to unconfirmed")
	}
	if r := get(h, "/confirm?t="+strings.Repeat("A", 64), ""); r.Code != 400 {
		t.Fatalf("garbage token: %d", r.Code)
	}
}

// Without a database the alert endpoints do not exist and the result page
// offers no form.
func TestWatchDisabled(t *testing.T) {
	h := newServer(t, &fake{}, nil).Routes()
	if w := post(h, "/watch", "https://check.example.com", "email=a%40b.example&host=api.example.com"); w.Code != 404 {
		t.Fatalf("watch without a database: %d", w.Code)
	}
	if w := get(h, "/check?host=api.example.com", ""); strings.Contains(w.Body.String(), `action="/watch"`) {
		t.Fatal("result page offers alerts without a database")
	}
}

// The service-wide cap on confirmations holds across addresses.
func TestWatchGlobalCap(t *testing.T) {
	s := newServer(t, &fake{}, nil)
	store := NewMemWatches()
	s.PerClient = limit.New(1000, 1000, 10)
	s.Watch = &Watching{Store: store, Mail: store, Links: alerts.Links{Key: make([]byte, 32), BaseURL: "https://check.example.com"},
		PerEmail: limit.New(1.0/1440, 1, 1000), Global: limit.New(1.0/60, 3, 10)}
	h := s.Routes()
	for i := 0; i < 6; i++ {
		post(h, "/watch", "https://check.example.com", "email=u"+strconv.Itoa(i)+"%40b.example&host=api.example.com")
	}
	if len(store.Mails) != 3 {
		t.Fatalf("%d confirmations sent past a cap of 3", len(store.Mails))
	}
}

func TestInternalAPI(t *testing.T) {
	f := &fake{}
	s := newServer(t, f, nil)
	h := s.InternalRoutes()
	for i := 0; i < 5; i++ {
		if w := get(h, "/internal/v1/check?host=api.example.com", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"fail"`) {
			t.Fatalf("internal check: %d", w.Code)
		}
	}
	if f.calls.Load() != 1 {
		t.Fatalf("internal API bypassed the cache: %d probes", f.calls.Load())
	}
	if w := get(h, "/internal/v1/check?host=169.254.170.2", ""); w.Code != 400 {
		t.Fatalf("IP literal accepted on the internal API: %d", w.Code)
	}
	// The per-client limit does not apply; the per-name limit does.
	s.CacheTTL = 0
	codes := map[int]int{}
	for i := 0; i < 4; i++ {
		codes[get(h, "/internal/v1/check?host=other.example.com", "").Code]++
	}
	if codes[200] != 2 || codes[429] != 2 {
		t.Fatalf("per-name limit on the internal API: %v", codes)
	}
	if w := get(h, "/check?host=api.example.com", ""); w.Code != 404 {
		t.Fatalf("public routes on the internal port: %d", w.Code)
	}
}

func TestBoth(t *testing.T) {
	a, b := limit.New(60, 2, 10), limit.New(60, 1, 10)
	if ok, _ := (Both{a, nil, b}).Allow("k"); !ok {
		t.Fatal("first request refused")
	}
	if ok, wait := (Both{a, b}).Allow("k"); ok || wait <= 0 {
		t.Fatal("second request allowed past the smaller bucket")
	}
}

// Serve shuts down cleanly when its context ends.
func TestServe(t *testing.T) {
	s := newServer(t, &fake{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, "127.0.0.1:0", "127.0.0.1:0") }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func post(h http.Handler, path, origin, form string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
