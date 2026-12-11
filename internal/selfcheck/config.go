package selfcheck

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/guard"
)

// Config is everything the service reads from its environment. Every
// setting has the production default from the Stage 0 plan (Table 13), so a
// task definition only sets what differs. Bad values stop the process at
// start-up rather than running with a guess.
type Config struct {
	Addr         string        // LISTEN_ADDR, default ":8080"
	InternalAddr string        // INTERNAL_ADDR, the alerts service's check API (":9090"); empty: not served
	Deadline     time.Time     // DEADLINE, RFC 3339; Chrome's enforcement date
	TrustXFF     bool          // TRUST_XFF=1 only behind the load balancer
	OptOut       []string      // OPT_OUT_DOMAINS, separated by spaces or commas
	CacheTTL     time.Duration // CACHE_TTL, default 5m; 0 disables the cache (load tests only)
	CheckTTL     time.Duration // CHECK_TIMEOUT, default 8s

	ClientPerMin, ClientBurst int // CLIENT_PER_MIN 10, CLIENT_BURST 5
	HostPerMin, HostBurst     int // HOST_PER_MIN 2, HOST_BURST 2
	TargetPerMin, TargetBurst int // TARGET_PER_MIN 60, TARGET_BURST 30
	MaxInflight               int // MAX_INFLIGHT 64

	UseKnownIntermediates bool // USE_KNOWN_INTERMEDIATES=1 loads the embedded CCADB list
	IPv6                  bool // PROBE_IPV6=1 once the egress-only gateway is in place

	// Alert sign-up, shared limits and opt-outs (Stage 1). All three are
	// needed together; without DATABASE_URL the service runs as in Stage 0.
	DatabaseURL    string // DATABASE_URL, postgres://...; never logged
	BaseURL        string // BASE_URL, https://check.example.com: links in e-mail, and the origin sign-ups must come from
	LinkKey        []byte // LINK_KEY, at least 32 characters: signs confirmation and unsubscribe links
	ConfirmPerHour int    // CONFIRM_PER_HOUR 200: confirmation e-mails sent per hour, across all tasks

	// Text for the public pages.
	SiteName   string       // SITE_NAME
	EgressIPs  []netip.Addr // PROBE_EGRESS_IP: the addresses IPv4 probes leave from (one per NAT gateway)
	EgressName string       // PROBE_EGRESS_NAME: their reverse DNS name
	EgressV6   netip.Prefix // PROBE_EGRESS_IPV6: the prefix IPv6 probes leave from (the VPC's /56)
	AbuseEmail string       // ABUSE_EMAIL
}

// DefaultDeadline is 00:00:00 UTC on 15 March 2027, the date announced by
// the Chrome Root Program. The deadline is configuration, not code: CAs were
// told it could move, and the page shows the date it used.
var DefaultDeadline = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

// LoadConfig reads the configuration through getenv (os.Getenv in
// production) and reports every bad value at once.
func LoadConfig(getenv func(string) string) (Config, error) {
	c := Config{
		Addr: ":8080", Deadline: DefaultDeadline, CacheTTL: 5 * time.Minute, CheckTTL: 8 * time.Second,
		ClientPerMin: 10, ClientBurst: 5, HostPerMin: 2, HostBurst: 2,
		TargetPerMin: 60, TargetBurst: 30, MaxInflight: 64, ConfirmPerHour: 200,
		SiteName: "Chrome P-256 deadline check",
	}
	var errs []error
	str := func(name string, dst *string) {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			*dst = v
		}
	}
	num := func(name string, dst *int, min, max int) {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			return
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < min || n > max {
			errs = append(errs, fmt.Errorf("%s=%q: want a whole number from %d to %d", name, v, min, max))
			return
		}
		*dst = n
	}
	dur := func(name string, dst *time.Duration, min, max time.Duration) {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			return
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < min || d > max {
			errs = append(errs, fmt.Errorf("%s=%q: want a duration from %s to %s", name, v, min, max))
			return
		}
		*dst = d
	}
	flag := func(name string, dst *bool) {
		switch v := strings.TrimSpace(getenv(name)); v {
		case "":
		case "1", "true":
			*dst = true
		case "0", "false":
			*dst = false
		default:
			errs = append(errs, fmt.Errorf("%s=%q: want 1 or 0", name, v))
		}
	}

	str("LISTEN_ADDR", &c.Addr)
	str("INTERNAL_ADDR", &c.InternalAddr)
	if v := strings.TrimSpace(getenv("DEADLINE")); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			errs = append(errs, fmt.Errorf("DEADLINE=%q: want RFC 3339, such as 2027-03-15T00:00:00Z", v))
		} else {
			c.Deadline = t.UTC()
		}
	}
	flag("TRUST_XFF", &c.TrustXFF)
	flag("USE_KNOWN_INTERMEDIATES", &c.UseKnownIntermediates)
	flag("PROBE_IPV6", &c.IPv6)
	dur("CACHE_TTL", &c.CacheTTL, 0, time.Hour)
	dur("CHECK_TIMEOUT", &c.CheckTTL, time.Second, 30*time.Second)
	num("CLIENT_PER_MIN", &c.ClientPerMin, 1, 100000)
	num("CLIENT_BURST", &c.ClientBurst, 1, 100000)
	num("HOST_PER_MIN", &c.HostPerMin, 1, 100000)
	num("HOST_BURST", &c.HostBurst, 1, 100000)
	num("TARGET_PER_MIN", &c.TargetPerMin, 1, 100000)
	num("TARGET_BURST", &c.TargetBurst, 1, 100000)
	num("MAX_INFLIGHT", &c.MaxInflight, 1, 4096)
	num("CONFIRM_PER_HOUR", &c.ConfirmPerHour, 1, 100000)

	for _, d := range fields(getenv("OPT_OUT_DOMAINS")) {
		h, err := guard.NormalizeHost(d)
		if err != nil {
			errs = append(errs, fmt.Errorf("OPT_OUT_DOMAINS: %q: %v", d, err))
			continue
		}
		c.OptOut = append(c.OptOut, h)
	}

	str("SITE_NAME", &c.SiteName)
	str("PROBE_EGRESS_NAME", &c.EgressName)
	for _, v := range fields(getenv("PROBE_EGRESS_IP")) {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			errs = append(errs, fmt.Errorf("PROBE_EGRESS_IP: %q: not an IPv4 address", v))
			continue
		}
		c.EgressIPs = append(c.EgressIPs, a)
	}
	if v := strings.TrimSpace(getenv("PROBE_EGRESS_IPV6")); v != "" {
		p, err := netip.ParsePrefix(v)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			errs = append(errs, fmt.Errorf("PROBE_EGRESS_IPV6=%q: want an IPv6 prefix, such as 2600:1f18:abc:de00::/56", v))
		} else {
			c.EgressV6 = p.Masked()
		}
	}
	if v := strings.TrimSpace(getenv("ABUSE_EMAIL")); v != "" {
		a, err := mail.ParseAddress(v)
		if err != nil || a.Name != "" {
			errs = append(errs, fmt.Errorf("ABUSE_EMAIL=%q: want a bare e-mail address", v))
		} else {
			c.AbuseEmail = a.Address
		}
	}

	c.DatabaseURL = strings.TrimSpace(getenv("DATABASE_URL"))
	if c.DatabaseURL != "" {
		if u, err := url.Parse(c.DatabaseURL); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			errs = append(errs, errors.New("DATABASE_URL: want a postgres:// URL")) // the value holds a password: never echo it
		}
		str("BASE_URL", &c.BaseURL)
		if u, err := url.Parse(c.BaseURL); err != nil || u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost") ||
			u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			errs = append(errs, fmt.Errorf("BASE_URL=%q: want the site's https:// origin, such as https://check.example.com", c.BaseURL))
		}
		c.BaseURL = strings.TrimSuffix(c.BaseURL, "/")
		c.LinkKey = []byte(getenv("LINK_KEY"))
		if len(c.LinkKey) < 32 {
			errs = append(errs, errors.New("LINK_KEY: want at least 32 characters when DATABASE_URL is set"))
		}
	}
	return c, errors.Join(errs...)
}

// fields splits a list separated by commas or white space.
func fields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}
