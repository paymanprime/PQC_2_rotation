package kex

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// HAProxy, Apache, Caddy and Envoy (S2.7b). HAProxy and Apache hand the
// list to the same OpenSSL function nginx does, so they share nginx's
// judgement and target; what differs is where the list is written and
// how each server fails when OpenSSL rejects it (measured in the lab:
// HAProxy's configuration check fails; Apache's passes, and the server then
// fails to start).

// opensslListFinding judges one OpenSSL group list found in a file.
func opensslListFinding(client, rel string, line int, subject, list string, ssl OpenSSLVersion, check, startNote string) (Finding, bool) {
	g := parseGroups(list)
	f := Finding{Surface: "tls", Client: client, File: rel, Line: line, Subject: subject, Current: list,
		Meta: map[string]string{"openssl": ssl.String(), "line": strconv.Itoa(line)}}
	hasHybrid := false
	for _, t := range g.Tiers {
		for _, n := range t {
			if isHybrid(n) {
				hasHybrid = true
			}
		}
	}
	if hasHybrid {
		return f, false // nginx's finer rules (tiers, guards) apply the same way; Stage 3 reports only lists without a hybrid
	}
	f.Rule, f.Reason, f.Target = "tls.groups.explicit-no-hybrid", "the list names no post-quantum hybrid group, so no client can negotiate one", nginxTarget(g)
	switch {
	case ssl.AtLeast(3, 5):
		f.Status = Change
	case ssl.Known:
		f.Status = Blocked
		f.Reason += fmt.Sprintf("; %s runs with OpenSSL %s, which has no ML-KEM: upgrade first", client, ssl)
	default:
		f.Status, f.Check = Assisted, check
	}
	if startNote != "" {
		f.Meta["verify"] = startNote
	}
	f.finish()
	return f, true
}

var (
	reHAGlobal = regexp.MustCompile(`^\s*ssl-default-bind-curves\s+(\S+)`)
	reHABind   = regexp.MustCompile(`^\s*bind\s.*\bcurves\s+(\S+)`)
	reApache   = regexp.MustCompile(`(?i)^\s*SSLOpenSSLConfCmd\s+(Groups|Curves)\s+(\S+)`)
)

func lines(src string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(src))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// HAProxy reads ssl-default-bind-curves (global) and the curves option of
// bind lines.
func HAProxy(rel, src string, ssl OpenSSLVersion) []Finding {
	var out []Finding
	for i, l := range lines(src) {
		var list, subj string
		if m := reHAGlobal.FindStringSubmatch(l); m != nil {
			list, subj = m[1], "global ssl-default-bind-curves"
		} else if m := reHABind.FindStringSubmatch(l); m != nil {
			list, subj = m[1], "bind curves"
		} else {
			continue
		}
		if f, ok := opensslListFinding("haproxy", rel, i+1, subj, list, ssl,
			"haproxy -vv | grep -i 'running on'   # OpenSSL 3.5 or later", "haproxy -c -f <config>"); ok {
			out = append(out, f)
		}
	}
	return out
}

// Apache reads SSLOpenSSLConfCmd Groups (or Curves).
func Apache(rel, src string, ssl OpenSSLVersion) []Finding {
	var out []Finding
	for i, l := range lines(src) {
		m := reApache.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if f, ok := opensslListFinding("apache", rel, i+1, "SSLOpenSSLConfCmd "+m[1], m[2], ssl,
			"apache2ctl -V; ldd $(which apache2) | grep ssl   # OpenSSL 3.5 or later",
			"start the server: apachectl configtest does not apply SSLOpenSSLConfCmd and passes a list OpenSSL rejects"); ok {
			out = append(out, f)
		}
	}
	return out
}

// ListEdit replaces the list on the finding's line (HAProxy and Apache).
func ListEdit(root string, f Finding) (Edit, error) {
	b, err := os.ReadFile(filepath.Join(root, f.File))
	if err != nil {
		return Edit{}, err
	}
	src := string(b)
	ls := strings.SplitAfter(src, "\n")
	n, _ := strconv.Atoi(f.Meta["line"])
	if n < 1 || n > len(ls) || !strings.Contains(ls[n-1], f.Current) {
		return Edit{}, fmt.Errorf("line moved")
	}
	ls[n-1] = strings.Replace(ls[n-1], f.Current, f.Target, 1)
	return Edit{f.File, src, strings.Join(ls, "")}, nil
}

var reCaddyCurves = regexp.MustCompile(`^\s*curves\s+(.+?)\s*$`)

// Caddy uses Go's TLS stack. A curves list without the hybrid keeps it off
// whatever Go builds Caddy; the hybrid name is accepted only by builds that
// know it (the lab's Caddy 2.6.2, built with Go 1.22, rejects it at
// validation). Always assisted: the build is not in the repository.
func Caddy(rel, src string) []Finding {
	var out []Finding
	for i, l := range lines(src) {
		m := reCaddyCurves.FindStringSubmatch(l)
		if m == nil || strings.Contains(strings.ToLower(m[1]), "mlkem") {
			continue
		}
		f := Finding{Surface: "tls", Client: "caddy-tls", File: rel, Line: i + 1, Subject: "tls curves", Current: m[1],
			Target: "x25519mlkem768 " + m[1], Rule: "tls.groups.explicit-no-hybrid", Status: Assisted,
			Reason: "the curves list names no hybrid group",
			Check:  "caddy build-info | grep '^go'   # Go 1.24 or later, then `caddy validate` with the new list",
			Meta:   map[string]string{"line": strconv.Itoa(i + 1)}}
		f.finish()
		out = append(out, f)
	}
	return out
}

var reEnvoyCurves = regexp.MustCompile(`^(\s*)ecdh_curves:\s*(.*)$`)

// Envoy sets groups in tls_params.ecdh_curves; builds whose TLS library
// knows X25519MLKEM768 accept it there. Always assisted.
func Envoy(rel, src string) []Finding {
	var out []Finding
	ls := lines(src)
	for i, l := range ls {
		m := reEnvoyCurves.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		cur := strings.TrimSpace(m[2])
		if cur == "" { // block list on the following lines
			var items []string
			for j := i + 1; j < len(ls); j++ {
				t := strings.TrimSpace(ls[j])
				if !strings.HasPrefix(t, "- ") {
					break
				}
				items = append(items, strings.Trim(strings.TrimPrefix(t, "- "), `"'`))
			}
			cur = strings.Join(items, ",")
		}
		if strings.Contains(strings.ToUpper(cur), "MLKEM") {
			continue
		}
		f := Finding{Surface: "tls", Client: "envoy", File: rel, Line: i + 1, Subject: "tls_params.ecdh_curves", Current: cur,
			Target: "X25519MLKEM768," + strings.Trim(cur, "[]"), Rule: "tls.groups.explicit-no-hybrid", Status: Assisted,
			Reason: "ecdh_curves names no hybrid group", Check: "envoy --version   # a build whose TLS library knows X25519MLKEM768"}
		f.finish()
		out = append(out, f)
	}
	return out
}
