package main

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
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
	Addr     string        // LISTEN_ADDR, default ":8080"
	Deadline time.Time     // DEADLINE, RFC 3339; Chrome's enforcement date
	TrustXFF bool          // TRUST_XFF=1 only behind the load balancer
	OptOut   []string      // OPT_OUT_DOMAINS, separated by spaces or commas
	CacheTTL time.Duration // CACHE_TTL, default 5m; 0 disables the cache (load tests only)
	CheckTTL time.Duration // CHECK_TIMEOUT, default 8s

	ClientPerMin, ClientBurst int // CLIENT_PER_MIN 10, CLIENT_BURST 5
	HostPerMin, HostBurst     int // HOST_PER_MIN 2, HOST_BURST 2
	TargetPerMin, TargetBurst int // TARGET_PER_MIN 60, TARGET_BURST 30
	MaxInflight               int // MAX_INFLIGHT 64

	UseKnownIntermediates bool // USE_KNOWN_INTERMEDIATES=1 loads the embedded CCADB list

	// Text for the public pages.
	SiteName   string     // SITE_NAME
	EgressIP   netip.Addr // PROBE_EGRESS_IP: the address every probe leaves from
	EgressName string     // PROBE_EGRESS_NAME: its reverse DNS name
	AbuseEmail string     // ABUSE_EMAIL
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
		TargetPerMin: 60, TargetBurst: 30, MaxInflight: 64,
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
	dur("CACHE_TTL", &c.CacheTTL, 0, time.Hour)
	dur("CHECK_TIMEOUT", &c.CheckTTL, time.Second, 30*time.Second)
	num("CLIENT_PER_MIN", &c.ClientPerMin, 1, 100000)
	num("CLIENT_BURST", &c.ClientBurst, 1, 100000)
	num("HOST_PER_MIN", &c.HostPerMin, 1, 100000)
	num("HOST_BURST", &c.HostBurst, 1, 100000)
	num("TARGET_PER_MIN", &c.TargetPerMin, 1, 100000)
	num("TARGET_BURST", &c.TargetBurst, 1, 100000)
	num("MAX_INFLIGHT", &c.MaxInflight, 1, 4096)

	for _, d := range strings.FieldsFunc(getenv("OPT_OUT_DOMAINS"), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	}) {
		h, err := guard.NormalizeHost(d)
		if err != nil {
			errs = append(errs, fmt.Errorf("OPT_OUT_DOMAINS: %q: %v", d, err))
			continue
		}
		c.OptOut = append(c.OptOut, h)
	}

	str("SITE_NAME", &c.SiteName)
	str("PROBE_EGRESS_NAME", &c.EgressName)
	if v := strings.TrimSpace(getenv("PROBE_EGRESS_IP")); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("PROBE_EGRESS_IP=%q: not an IP address", v))
		}
		c.EgressIP = a
	}
	if v := strings.TrimSpace(getenv("ABUSE_EMAIL")); v != "" {
		a, err := mail.ParseAddress(v)
		if err != nil || a.Name != "" {
			errs = append(errs, fmt.Errorf("ABUSE_EMAIL=%q: want a bare e-mail address", v))
		} else {
			c.AbuseEmail = a.Address
		}
	}
	return c, errors.Join(errs...)
}
