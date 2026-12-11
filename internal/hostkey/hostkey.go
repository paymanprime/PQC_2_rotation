// Package hostkey plans and tracks an SSH host-key rotation in three
// stages: (1) the server offers the new key beside the old one, and clients
// that connect learn it through OpenSSH's host-key update extension, over a
// session the old key authenticates; (2) the platform watches the server's
// log until every known client has connected since stage 1; (3) the old key
// is removed. A client that never connected in stage 2 fails closed at
// stage 3 ("host key has changed"), which is why stage 2 waits for it.
package hostkey

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Stage edits an sshd_config text. Stage 1 inserts a HostKey line for the
// new key after the last existing HostKey line; stage 3 removes the line
// for the old key. Everything else is left byte for byte.
func AddHostKey(cfg, newKey string) (string, error) {
	lines := strings.SplitAfter(cfg, "\n")
	last := -1
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) >= 2 && strings.EqualFold(f[0], "HostKey") {
			if f[1] == newKey {
				return cfg, nil // already there: idempotent
			}
			last = i
		}
		if len(f) >= 1 && strings.EqualFold(f[0], "Match") {
			break // HostKey is not allowed inside Match
		}
	}
	if last < 0 {
		return "", fmt.Errorf("no HostKey line: the server uses its default keys; write them out first")
	}
	add := "HostKey " + newKey + "\n"
	if !strings.HasSuffix(lines[last], "\n") {
		lines[last] += "\n"
	}
	out := append(append(append([]string{}, lines[:last+1]...), add), lines[last+1:]...)
	return strings.Join(out, ""), nil
}

func RemoveHostKey(cfg, oldKey string) (string, error) {
	lines := strings.SplitAfter(cfg, "\n")
	var out []string
	found, others := false, 0
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) >= 2 && strings.EqualFold(f[0], "HostKey") {
			if f[1] == oldKey {
				found = true
				continue
			}
			others++
		}
		out = append(out, l)
	}
	if !found {
		return cfg, nil
	}
	if others == 0 {
		return "", fmt.Errorf("refusing to remove the only HostKey")
	}
	return strings.Join(out, ""), nil
}

// Accepted is one authenticated session from the server's log.
type Accepted struct {
	Time   time.Time
	User   string
	From   string
	KeyFP  string // the client's user-key fingerprint: the client's identity
	Method string
}

var (
	reAccepted = regexp.MustCompile(`Accepted (publickey|password|keyboard-interactive/pam) for (\S+) from (\S+) port \d+ ssh2(?:: (\S+) (\S+))?`)
	reSyslogTS = regexp.MustCompile(`^([A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d) `)
	reISOTS    = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d))`)
)

// ParseAccepted reads "Accepted ..." lines in syslog, ISO 8601 (journald
// short-iso) or bare form; bare lines take the time `seen`.
func ParseAccepted(lines []string, year int, seen time.Time) []Accepted {
	var out []Accepted
	for _, l := range lines {
		m := reAccepted.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		a := Accepted{User: m[2], From: m[3], Method: m[1], KeyFP: m[5], Time: seen}
		if t := reISOTS.FindStringSubmatch(l); t != nil {
			if ts, err := time.Parse(time.RFC3339, strings.Replace(t[1], "+0000", "Z", 1)); err == nil {
				a.Time = ts
			}
		} else if t := reSyslogTS.FindStringSubmatch(l); t != nil {
			if ts, err := time.Parse("2006 Jan _2 15:04:05", fmt.Sprintf("%d %s", year, t[1])); err == nil {
				a.Time = ts
			}
		}
		out = append(out, a)
	}
	return out
}

// ClientID identifies a client across sessions: the user and, when the
// session used a key, the key's fingerprint; otherwise the source address.
func (a Accepted) ClientID() string {
	if a.KeyFP != "" {
		return a.User + " " + a.KeyFP
	}
	return a.User + "@" + a.From
}

// Readiness answers stage 2: which known clients have not connected since
// stage 1 began. Known clients are those seen in the lookback window
// before stage 1 (the platform keeps the last 90 days of client ids, never
// the log lines).
type Readiness struct {
	Known     int      `json:"known"`
	Updated   int      `json:"updated"`
	Remaining []string `json:"remaining"`
	Ready     bool     `json:"ready"`
}

func Ready(sessions []Accepted, stage1 time.Time, lookback time.Duration) Readiness {
	known := map[string]bool{}
	updated := map[string]bool{}
	for _, s := range sessions {
		switch {
		case !s.Time.Before(stage1):
			updated[s.ClientID()] = true
			known[s.ClientID()] = true
		case s.Time.After(stage1.Add(-lookback)):
			known[s.ClientID()] = true
		}
	}
	r := Readiness{Known: len(known), Updated: len(updated)}
	for id := range known {
		if !updated[id] {
			r.Remaining = append(r.Remaining, id)
		}
	}
	sort.Strings(r.Remaining)
	r.Ready = len(r.Remaining) == 0 && r.Known > 0
	return r
}

// NewKeyType chooses the replacement host key. Where both ends run
// OpenSSH 10.6 or later the hybrid post-quantum signature is enabled;
// otherwise Ed25519, or ECDSA P-384 where a policy requires NIST curves.
func NewKeyType(serverMajor, serverMinor int, clientsAt106 bool, nistOnly bool) string {
	switch {
	case (serverMajor > 10 || serverMajor == 10 && serverMinor >= 6) && clientsAt106:
		return "ssh-mldsa44-ed25519"
	case nistOnly:
		return "ecdsa-sha2-nistp384"
	}
	return "ssh-ed25519"
}

// Host certificates (for fleets above about 20 hosts). Clients trust a host
// CA once, through a known_hosts line; each server presents a certificate
// for its key. Rotating a host key is then a server-side change only:
// issue a certificate for the new key and switch the HostKey and
// HostCertificate lines together. No client file changes, so there is no
// stage 2 to wait for.

// SignArgs are the ssh-keygen arguments that issue a host certificate.
// The CA key stays where the customer keeps it (on the runner's host or in
// their own signer); the platform only prepares the command.
func SignArgs(caKey, hostPub, identity string, principals []string, validity string) []string {
	return []string{"-q", "-s", caKey, "-I", identity, "-h", "-n", strings.Join(principals, ","), "-V", validity, hostPub}
}

// KnownHostsCA is the client-side trust line for a host CA. Patterns follow
// known_hosts syntax: "*.example.com", or "[host]:port" for a non-22 port.
func KnownHostsCA(patterns []string, caPub string) string {
	return "@cert-authority " + strings.Join(patterns, ",") + " " + strings.TrimSpace(caPub) + "\n"
}
