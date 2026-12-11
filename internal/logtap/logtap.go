// Package logtap turns server logs into the counts the canary controller
// and the evidence record need: handshakes, failures and negotiated key
// exchange, per client class. It reads nginx access and error logs, AWS
// load-balancer connection logs and sshd logs. It never keeps a log line:
// only counters leave the customer's network.
package logtap

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Format is a compiled nginx log_format: each $variable becomes a capture.
type Format struct {
	re    *regexp.Regexp
	names []string
}

var reVar = regexp.MustCompile(`\$\{?([a-z0-9_]+)\}?`)

// CompileFormat compiles an nginx log_format string, as written inside
// the quotes of the directive.
func CompileFormat(f string) (*Format, error) {
	var b strings.Builder
	b.WriteString("^")
	var names []string
	last := 0
	locs := reVar.FindAllStringSubmatchIndex(f, -1)
	for i, m := range locs {
		b.WriteString(regexp.QuoteMeta(f[last:m[0]]))
		names = append(names, f[m[2]:m[3]])
		if i == len(locs)-1 && m[1] == len(f) {
			b.WriteString("(.*)")
		} else {
			b.WriteString("(.*?)")
		}
		last = m[1]
	}
	b.WriteString(regexp.QuoteMeta(f[last:]))
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, err
	}
	return &Format{re: re, names: names}, nil
}

func (f *Format) Parse(line string) (map[string]string, bool) {
	m := f.re.FindStringSubmatch(line)
	if m == nil {
		return nil, false
	}
	out := make(map[string]string, len(f.names))
	for i, n := range f.names {
		out[n] = m[i+1]
	}
	return out, true
}

// Group normalises a key-exchange name from any of the logs to the TLS
// registry name. nginx prints groups OpenSSL does not name in hex; builds
// since April 2025 name provider groups such as the hybrid.
func Group(s string) string {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "-":
		return ""
	case "0x11ec", "x25519mlkem768":
		return "X25519MLKEM768"
	case "0x11eb", "secp256r1mlkem768":
		return "SecP256r1MLKEM768"
	case "0x11ed", "secp384r1mlkem1024":
		return "SecP384r1MLKEM1024"
	case "x25519", "0x001d":
		return "X25519"
	case "prime256v1", "secp256r1", "p-256", "0x0017":
		return "P-256"
	case "secp384r1", "p-384", "0x0018":
		return "P-384"
	case "secp521r1", "p-521", "0x0019":
		return "P-521"
	}
	return s
}

// PostQuantum reports whether a normalised group or SSH method is hybrid
// post-quantum.
func PostQuantum(g string) bool {
	l := strings.ToLower(g)
	return strings.Contains(l, "mlkem") || strings.Contains(l, "sntrup")
}

// Tally counts one log's events per class.
type Tally struct {
	Handshakes map[string]int            `json:"handshakes"`
	Failures   map[string]int            `json:"failures"`
	Groups     map[string]map[string]int `json:"groups"`
	Reasons    map[string]int            `json:"failure_reasons,omitempty"`
	Skipped    int                       `json:"unparsed_lines"`
}

func NewTally() *Tally {
	return &Tally{Handshakes: map[string]int{}, Failures: map[string]int{}, Groups: map[string]map[string]int{}, Reasons: map[string]int{}}
}

func (t *Tally) add(class, group string, ok bool, reason string) {
	t.Handshakes[class]++
	if !ok {
		t.Failures[class]++
		if reason != "" {
			t.Reasons[reason]++
		}
		return
	}
	if t.Groups[class] == nil {
		t.Groups[class] = map[string]int{}
	}
	t.Groups[class][group]++
}

// Merge adds another tally's counts to this one: an arm's access and error
// logs, or several hosts of one arm.
func (t *Tally) Merge(o *Tally) {
	if o == nil {
		return
	}
	for k, v := range o.Handshakes {
		t.Handshakes[k] += v
	}
	for k, v := range o.Failures {
		t.Failures[k] += v
	}
	for k, gs := range o.Groups {
		if t.Groups[k] == nil {
			t.Groups[k] = map[string]int{}
		}
		for g, v := range gs {
			t.Groups[k][g] += v
		}
	}
	if t.Reasons == nil {
		t.Reasons = map[string]int{}
	}
	for k, v := range o.Reasons {
		t.Reasons[k] += v
	}
	t.Skipped += o.Skipped
}

// Totals is all classes together: handshakes and failures.
func (t *Tally) Totals() (handshakes, failures int) {
	for _, v := range t.Handshakes {
		handshakes += v
	}
	for _, v := range t.Failures {
		failures += v
	}
	return
}

// PQShare is the share of successful handshakes in a class that used a
// hybrid group.
func (t *Tally) PQShare(class string) float64 {
	n, pq := 0, 0
	for g, c := range t.Groups[class] {
		n += c
		if PostQuantum(g) {
			pq += c
		}
	}
	if n == 0 {
		return 0
	}
	return float64(pq) / float64(n)
}

// Classifier maps a user agent (or other client signal) to a class.
type Classifier func(ua string) string

// DefaultClassifier sorts user agents into the families the canary keeps
// apart: browsers, the main HTTP libraries and their TLS stacks, and other.
func DefaultClassifier(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case l == "" || l == "-":
		return "unknown"
	case strings.Contains(l, "go-http-client"):
		return "go"
	case strings.Contains(l, "java/") || strings.Contains(l, "okhttp") || strings.Contains(l, "apache-httpclient"):
		return "java"
	case strings.Contains(l, "python") || strings.Contains(l, "curl/") || strings.Contains(l, "wget"):
		return "openssl-clients"
	case strings.Contains(l, "mozilla/"):
		return "browsers"
	}
	return "other"
}

// NginxAccess reads access-log lines written with a format that includes
// $ssl_protocol and $ssl_curve (and $http_user_agent for classes). An
// access line is a request, not a handshake: with keep-alive one handshake
// carries many requests. When the format also has $connection_requests,
// only the first request on each connection is counted, so the tally
// counts connections, as the error log does.
func NginxAccess(f *Format, lines []string, classify Classifier) (*Tally, error) {
	if !strings.Contains(strings.Join(f.names, " "), "ssl_curve") {
		return nil, fmt.Errorf("log_format must include $ssl_curve")
	}
	t := NewTally()
	for _, l := range lines {
		m, ok := f.Parse(l)
		if !ok {
			t.Skipped++
			continue
		}
		if m["ssl_protocol"] == "" || m["ssl_protocol"] == "-" {
			continue // plain HTTP
		}
		if n, ok := m["connection_requests"]; ok && n != "1" {
			continue // a later request on a connection already counted
		}
		t.add(classify(m["http_user_agent"]), Group(m["ssl_curve"]), true, "")
	}
	return t, nil
}

// nginx logs a handshake the client caused to fail at level info, e.g.
//
//	... SSL_do_handshake() failed (SSL: error:0A000065:SSL routines::no suitable key share) while SSL handshaking, client: 127.0.0.1, server: ...
var reNginxFail = regexp.MustCompile(`SSL_do_handshake\(\) failed \(SSL: error:[0-9A-Fa-f]+:SSL routines:[^:]*:([^)]*)\).*while SSL handshaking`)

// NginxErrors counts failed handshakes from the error log. A failure
// carries no user agent, so its class is "unclassified".
func NginxErrors(lines []string, t *Tally) {
	for _, l := range lines {
		if m := reNginxFail.FindStringSubmatch(l); m != nil {
			t.add("unclassified", "", false, strings.TrimSpace(m[1]))
		}
	}
}

// ALB connection log: space-separated fields, the certificate subject
// quoted. Field numbers as AWS documents them.
func splitALB(line string) []string {
	var out []string
	for len(line) > 0 {
		line = strings.TrimLeft(line, " ")
		if line == "" {
			break
		}
		if line[0] == '"' {
			end := strings.Index(line[1:], "\"")
			if end < 0 {
				out = append(out, line[1:])
				break
			}
			out = append(out, line[1:1+end])
			line = line[2+end:]
			continue
		}
		sp := strings.IndexByte(line, ' ')
		if sp < 0 {
			out = append(out, line)
			break
		}
		out = append(out, line[:sp])
		line = line[sp:]
	}
	return out
}

type ALBConn struct {
	Time, ClientIP, Protocol, Cipher, Status, KeyExchange string
	Port                                                  int
	Latency                                               float64
}

func ParseALB(line string) (ALBConn, bool) {
	f := splitALB(line)
	if len(f) < 11 {
		return ALBConn{}, false
	}
	c := ALBConn{Time: f[0], ClientIP: f[1], Protocol: f[4], Cipher: f[5], Status: f[10]}
	if len(f) > 12 { // field 13, added for post-quantum policies; older files stop at 12
		c.KeyExchange = f[12]
	}
	c.Port, _ = strconv.Atoi(f[3])
	c.Latency, _ = strconv.ParseFloat(f[6], 64)
	return c, true
}

// ALBConnections counts a connection log file. Connections carry no user
// agent; the class is the listener port, which separates the canary
// listener from the control one when the rollout plan uses two.
func ALBConnections(lines []string, t *Tally) {
	for _, l := range lines {
		c, ok := ParseALB(l)
		if !ok {
			t.Skipped++
			continue
		}
		if c.Protocol == "-" {
			continue
		}
		class := "port-" + strconv.Itoa(c.Port)
		if c.Status == "Success" {
			t.add(class, Group(c.KeyExchange), true, "")
		} else {
			t.add(class, "", false, strings.TrimPrefix(c.Status, "Failed:"))
		}
	}
}

// ALBListener counts the connections to one listener port (0: every port)
// under the single class "alb": a canary that compares two listeners has
// no client classes, and the pooled test decides (Section 6.2).
func ALBListener(lines []string, port int, t *Tally) {
	for _, l := range lines {
		c, ok := ParseALB(l)
		if !ok {
			t.Skipped++
			continue
		}
		if c.Protocol == "-" || port != 0 && c.Port != port {
			continue
		}
		if c.Status == "Success" {
			t.add("alb", Group(c.KeyExchange), true, "")
		} else {
			t.add("alb", "", false, strings.TrimPrefix(c.Status, "Failed:"))
		}
	}
}

// sshd at LogLevel DEBUG1 writes the negotiated method for each session.
var reSSHDKex = regexp.MustCompile(`debug1: kex: algorithm: (\S+)`)

// A negotiation failure is logged at the default level (INFO):
//
//	Unable to negotiate with 127.0.0.1 port 40112: no matching key exchange method found. Their offer: curve25519-sha256 [preauth]
var reSSHDFail = regexp.MustCompile(`Unable to negotiate with \S+ port \d+: (no matching [a-z ]+ found)`)

func SSHD(lines []string, t *Tally) {
	for _, l := range lines {
		if m := reSSHDKex.FindStringSubmatch(l); m != nil {
			t.add("ssh", m[1], true, "")
		} else if m := reSSHDFail.FindStringSubmatch(l); m != nil {
			t.add("ssh", "", false, m[1])
		}
	}
}
