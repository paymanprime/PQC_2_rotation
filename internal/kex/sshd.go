package kex

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// OpenSSH versions and post-quantum key exchange: sntrup761x25519-sha512
// from 9.0 (under its @openssh.com name until 9.9), mlkem768x25519-sha256
// from 9.9 and the default from 10.0. An algorithm name sshd does not know
// is a configuration error that stops it from starting, so the list written
// depends on the server's version, read from its banner.

type SSHVersion struct {
	Major, Minor int
	Known        bool
}

var reBanner = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

func ParseSSHBanner(b string) SSHVersion {
	m := reBanner.FindStringSubmatch(b)
	if m == nil {
		return SSHVersion{}
	}
	a, _ := strconv.Atoi(m[1])
	c, _ := strconv.Atoi(m[2])
	return SSHVersion{a, c, true}
}

var reSSHBare = regexp.MustCompile(`^(\d+)\.(\d+)`)

// ParseOpenSSH reads what a person answers: the banner, `ssh -V` output
// ("OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13 ...") or a bare "9.6".
func ParseOpenSSH(s string) SSHVersion {
	if v := ParseSSHBanner(s); v.Known {
		return v
	}
	m := reSSHBare.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return SSHVersion{}
	}
	a, _ := strconv.Atoi(m[1])
	c, _ := strconv.Atoi(m[2])
	return SSHVersion{a, c, true}
}

func (v SSHVersion) atLeast(a, b int) bool {
	return v.Known && (v.Major > a || (v.Major == a && v.Minor >= b))
}

// PQKex returns the post-quantum algorithms the server knows, best first.
func (v SSHVersion) PQKex() []string {
	switch {
	case v.atLeast(9, 9):
		// The @openssh.com name works from 9.0 on, including after 9.9
		// added the unsuffixed one, so it is the safe spelling.
		return []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"}
	case v.atLeast(9, 0):
		return []string{"sntrup761x25519-sha512@openssh.com"}
	}
	return nil
}

var sshPQ = map[string]bool{"mlkem768x25519-sha256": true, "sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true}

// sshdLine is one keyword line, in the order sshd reads it.
type sshdLine struct {
	File    string
	Line    int
	Keyword string
	Value   string
	InMatch bool
}

// readSSHD expands Include in place. sshd uses the first value it reads for
// a keyword, so an Include of drop-ins at the top of sshd_config (as Debian
// and Ubuntu ship it) overrides what follows.
func readSSHD(root, rel string, depth int, inMatch bool) ([]sshdLine, error) {
	if depth > 8 {
		return nil, fmt.Errorf("include depth")
	}
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		return nil, err
	}
	var out []sshdLine
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		kw, val, _ := strings.Cut(l, " ")
		if k2, v2, ok := strings.Cut(l, "="); ok && !strings.Contains(k2, " ") {
			kw, val = k2, v2
		}
		kw, val = strings.ToLower(strings.TrimSpace(kw)), strings.TrimSpace(val)
		if kw == "match" {
			inMatch = true
		}
		if kw == "include" {
			for _, pat := range strings.Fields(val) {
				p := strings.TrimPrefix(pat, "/etc/ssh/")
				if !filepath.IsAbs(pat) {
					p = pat
				}
				dir := filepath.Dir(rel)
				matches, _ := filepath.Glob(filepath.Join(root, dir, p))
				slices.Sort(matches)
				for _, m := range matches {
					r, _ := filepath.Rel(root, m)
					sub, err := readSSHD(root, r, depth+1, inMatch)
					if err != nil {
						return nil, err
					}
					out = append(out, sub...)
				}
			}
			continue
		}
		out = append(out, sshdLine{rel, n, kw, val, inMatch})
	}
	return out, nil
}

// SSHD finds the effective KexAlgorithms of each sshd_config under root.
// version is the server's OpenSSH version, from its banner.
func SSHD(root string, version SSHVersion) []Finding {
	var out []Finding
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		// sshd_config itself, or a template of it in configuration
		// management (sshd_config.j2, .erb, .tmpl, .tpl): the template is
		// the source a change must edit.
		if err != nil || d.IsDir() || !isSSHDConfigName(d.Name()) {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		lines, err := readSSHD(root, rel, 0, false)
		if err != nil {
			return nil
		}
		for _, l := range lines {
			if l.Keyword != "kexalgorithms" || l.InMatch {
				continue
			}
			out = append(out, sshdFinding(rel, l, version))
			break // first value wins
		}
		return nil
	})
	return out
}

func sshdFinding(cfg string, l sshdLine, v SSHVersion) Finding {
	f := Finding{Surface: "ssh", Client: "sshd", File: l.File, Line: l.Line, Subject: cfg + " KexAlgorithms", Current: l.Value,
		Meta: map[string]string{"line": strconv.Itoa(l.Line), "openssh": fmt.Sprintf("%d.%d", v.Major, v.Minor)}}
	val := l.Value
	mode := ""
	if val != "" && strings.ContainsRune("+-^", rune(val[0])) {
		mode, val = val[:1], val[1:]
	}
	algs := strings.Split(val, ",")
	hasPQ := false
	for _, a := range algs {
		if sshPQ[a] {
			hasPQ = true
		}
	}
	switch {
	case (mode == "+" || mode == "^") && v.atLeast(9, 0):
		f.Status, f.Reason = Compliant, "adds to the default list, which leads with a post-quantum algorithm from 9.0"
	case mode == "-" && !hasPQ && v.atLeast(9, 0):
		f.Status, f.Reason = Compliant, "removes algorithms from a default that leads with a post-quantum one"
	case hasPQ && mode == "":
		f.Status, f.Reason = Compliant, "names a post-quantum algorithm"
		if !sshPQ[algs[0]] {
			f.Status, f.Rule, f.Reason = Change, "ssh.kex.pq-not-first", "a post-quantum algorithm is listed but not first, so a client that prefers classical gets it"
		}
	default:
		f.Rule, f.Reason = "ssh.kex.explicit-no-pq", "the list names no post-quantum algorithm"
		f.Status = Change
	}
	if f.Status == Change {
		pq := v.PQKex()
		switch {
		case !v.Known:
			f.Status, f.Check = Assisted, "ssh -V on the server (or read its banner): the list written depends on the OpenSSH version"
			pq = []string{"sntrup761x25519-sha512@openssh.com"}
		case pq == nil:
			f.Status = Blocked
			f.Reason += fmt.Sprintf("; OpenSSH %d.%d has no post-quantum key exchange: upgrade to 9.0 or later", v.Major, v.Minor)
		}
		var rest []string
		for _, a := range algs {
			if a != "" && !slices.Contains(pq, a) {
				rest = append(rest, a)
			}
		}
		if mode == "-" {
			rest = nil // the default list follows; write an explicit one
		}
		for i, a := range rest {
			if a == "sntrup761x25519-sha512" && !v.atLeast(9, 9) {
				rest[i] = "" // unknown before 9.9
			}
		}
		rest = slices.DeleteFunc(rest, func(a string) bool { return a == "" || slices.Contains(pq, a) })
		f.Target = strings.Join(append(slices.Clone(pq), rest...), ",")
	}
	f.finish()
	return f
}

// SSHDEdit rewrites the KexAlgorithms line, keeping its keyword spelling.
func SSHDEdit(root string, f Finding) (Edit, error) {
	b, err := os.ReadFile(filepath.Join(root, f.File))
	if err != nil {
		return Edit{}, err
	}
	src := string(b)
	lines := strings.SplitAfter(src, "\n")
	n, _ := strconv.Atoi(f.Meta["line"])
	if n < 1 || n > len(lines) {
		return Edit{}, fmt.Errorf("line moved")
	}
	l := lines[n-1]
	indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
	kw := strings.Fields(strings.TrimSpace(l))[0]
	kw, _, _ = strings.Cut(kw, "=")
	nl := ""
	if strings.HasSuffix(l, "\n") {
		nl = "\n"
	}
	lines[n-1] = indent + kw + " " + f.Target + nl
	return Edit{f.File, src, strings.Join(lines, "")}, nil
}

func isSSHDConfigName(n string) bool {
	switch n {
	case "sshd_config", "sshd_config.j2", "sshd_config.jinja", "sshd_config.erb", "sshd_config.tmpl", "sshd_config.tpl":
		return true
	}
	return false
}
