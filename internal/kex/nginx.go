package kex

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Directive is one nginx directive with its block, if any.
type Directive struct {
	Name  string
	Args  []string
	File  string // relative to the scan root
	Line  int
	Block []*Directive
	// Offsets of the directive in its file: [start of name, end after ';'].
	Start, End int
}

// ParseNginx parses nginx configuration syntax: directives end with ';',
// blocks are braced, '#' starts a comment outside quotes, and arguments may
// be quoted with single or double quotes.
func ParseNginx(file, src string) ([]*Directive, error) {
	type frame struct {
		list *[]*Directive
	}
	var root []*Directive
	stack := []frame{{&root}}
	var cur *Directive
	var tok strings.Builder
	inTok := false
	line := 1
	flush := func(at int) {
		if !inTok {
			return
		}
		if cur == nil {
			cur = &Directive{Name: tok.String(), File: file, Line: line, Start: at - tok.Len()}
		} else {
			cur.Args = append(cur.Args, tok.String())
		}
		tok.Reset()
		inTok = false
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\n':
			flush(i)
			line++
		case c == ' ' || c == '\t' || c == '\r':
			flush(i)
		case c == '#':
			flush(i)
			for i < len(src) && src[i] != '\n' {
				i++
			}
			i--
		case c == '"' || c == '\'':
			q := c
			start := i
			j := i + 1
			var sb strings.Builder
			for ; j < len(src) && src[j] != q; j++ {
				if src[j] == '\\' && j+1 < len(src) {
					j++
				}
				if src[j] == '\n' {
					line++
				}
				sb.WriteByte(src[j])
			}
			if j >= len(src) {
				return nil, fmt.Errorf("%s:%d: unterminated quote", file, line)
			}
			if cur == nil {
				cur = &Directive{Name: sb.String(), File: file, Line: line, Start: start}
			} else {
				cur.Args = append(cur.Args, sb.String())
			}
			i = j
		case c == ';':
			flush(i)
			if cur == nil {
				return nil, fmt.Errorf("%s:%d: unexpected ';'", file, line)
			}
			cur.End = i + 1
			*stack[len(stack)-1].list = append(*stack[len(stack)-1].list, cur)
			cur = nil
		case c == '{':
			flush(i)
			if cur == nil {
				return nil, fmt.Errorf("%s:%d: unexpected '{'", file, line)
			}
			*stack[len(stack)-1].list = append(*stack[len(stack)-1].list, cur)
			cur.Block = []*Directive{} // non-nil even when empty: a block is never a simple directive
			stack = append(stack, frame{&cur.Block})
			cur = nil
		case c == '}':
			flush(i)
			if len(stack) == 1 || cur != nil {
				return nil, fmt.Errorf("%s:%d: unexpected '}'", file, line)
			}
			stack = stack[:len(stack)-1]
		default:
			tok.WriteByte(c)
			inTok = true
		}
	}
	flush(len(src))
	if cur != nil || len(stack) != 1 {
		return nil, fmt.Errorf("%s: unexpected end of file", file)
	}
	return root, nil
}

// OpenSSL group lists (ssl_ecdh_curve) in the 3.5 syntax: tiers separated
// by '/', groups by ':', a '?' prefix ignores an unknown name, '*' marks a
// key share a client sends, '-' removes a group.
type groupList struct {
	Tiers [][]string // names without prefixes
	Raw   string
	Guard map[string]bool // names written with '?'
}

func parseGroups(s string) groupList {
	g := groupList{Raw: s, Guard: map[string]bool{}}
	for _, tier := range strings.Split(s, "/") {
		var names []string
		for _, n := range strings.Split(tier, ":") {
			n = strings.TrimSpace(n)
			if n == "" {
				continue
			}
			bare := strings.TrimLeft(n, "?*-")
			if strings.Contains(n[:len(n)-len(bare)], "?") {
				g.Guard[strings.ToLower(bare)] = true
			}
			names = append(names, bare)
		}
		if len(names) > 0 {
			g.Tiers = append(g.Tiers, names)
		}
	}
	return g
}

var hybrids = map[string]bool{"x25519mlkem768": true, "secp256r1mlkem768": true, "secp384r1mlkem1024": true,
	"mlkem512": true, "mlkem768": true, "mlkem1024": true}

func isHybrid(n string) bool { return hybrids[strings.ToLower(n)] }

// classicalOnly lists the groups of a list in order, without hybrids.
func (g groupList) classical() []string {
	var out []string
	for _, t := range g.Tiers {
		for _, n := range t {
			if !isHybrid(n) && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// nginxTarget is the value the template writes: the hybrid alone in a first
// tier, guarded by '?', then the groups the server already accepted, in one
// tier so that the client's key share chooses among them and no client that
// connected before needs an extra round trip. A list of only P-384 and
// P-521 is a CNSA-style profile and gets the P-384 hybrid.
func nginxTarget(g groupList) string {
	cls := g.classical()
	cnsa := len(cls) > 0
	for _, n := range cls {
		switch strings.ToLower(n) {
		case "secp384r1", "p-384", "secp521r1", "p-521":
		default:
			cnsa = false
		}
	}
	if cnsa {
		return "?SecP384r1MLKEM1024/" + strings.Join(cls, ":")
	}
	return "?X25519MLKEM768/" + strings.Join(cls, ":")
}

// OpenSSLVersion is "3.5.4"-style; ok is false if unknown.
type OpenSSLVersion struct {
	Major, Minor, Patch int
	Known               bool
}

var reOpenSSL = regexp.MustCompile(`(?:running with|built with) OpenSSL (\d+)\.(\d+)\.(\d+)`)

// ParseNginxV reads `nginx -V`: the OpenSSL nginx runs with, which is the one
// "running with" names if present, else "built with".
func ParseNginxV(out string) OpenSSLVersion {
	var v OpenSSLVersion
	for _, m := range reOpenSSL.FindAllStringSubmatch(out, -1) {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		c, _ := strconv.Atoi(m[3])
		v = OpenSSLVersion{a, b, c, true}
		if strings.HasPrefix(m[0], "running") {
			break
		}
	}
	return v
}

var reOpenSSLBare = regexp.MustCompile(`^(?:OpenSSL\s+)?(\d+)\.(\d+)(?:\.(\d+))?`)

// ParseOpenSSL reads what a person answers: `nginx -V` output, a line such
// as "OpenSSL 3.5.0" or a bare "3.5.0".
func ParseOpenSSL(s string) OpenSSLVersion {
	if v := ParseNginxV(s); v.Known {
		return v
	}
	m := reOpenSSLBare.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return OpenSSLVersion{}
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return OpenSSLVersion{a, b, c, true}
}

func (v OpenSSLVersion) AtLeast(a, b int) bool {
	return v.Known && (v.Major > a || (v.Major == a && v.Minor >= b))
}

func (v OpenSSLVersion) String() string {
	if !v.Known {
		return "unknown"
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// Nginx finds ssl_ecdh_curve settings in the nginx configurations under
// root. ssl is the OpenSSL that the nginx running this configuration uses,
// when the caller knows it (from `nginx -V`, or from a probe that saw a
// hybrid group negotiated); unknown makes every change assisted.
func Nginx(root string, ssl OpenSSLVersion) ([]Finding, []string, error) {
	var findings []Finding
	var problems []string
	seen := map[string]bool{}
	var files []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if !d.IsDir() && (d.Name() == "nginx.conf" || strings.HasSuffix(d.Name(), ".conf")) && looksLikeNginx(p) {
			files = append(files, p)
		}
		return nil
	})
	// Roots first: nginx.conf files pull in their includes; any other .conf
	// not reached that way is read on its own.
	slices.SortStableFunc(files, func(a, b string) int {
		ra, rb := filepath.Base(a) == "nginx.conf", filepath.Base(b) == "nginx.conf"
		switch {
		case ra && !rb:
			return -1
		case rb && !ra:
			return 1
		}
		return strings.Compare(a, b)
	})
	var visit func(path string, depth int) []*Directive
	visit = func(path string, depth int) []*Directive {
		rel, _ := filepath.Rel(root, path)
		if seen[rel] || depth > 8 {
			return nil
		}
		seen[rel] = true
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		ds, err := ParseNginx(rel, string(b))
		if err != nil {
			problems = append(problems, err.Error())
			return nil
		}
		var expand func(list []*Directive) []*Directive
		expand = func(list []*Directive) []*Directive {
			var out []*Directive
			for _, d := range list {
				if d.Name == "include" && len(d.Args) == 1 {
					pat := d.Args[0]
					var matches []string
					for _, base := range []string{filepath.Dir(path), root} {
						p := pat
						if filepath.IsAbs(p) {
							// /etc/nginx/conf.d/*.conf -> try under the repository
							p = strings.TrimPrefix(p, "/etc/nginx/")
						}
						if m, _ := filepath.Glob(filepath.Join(base, p)); len(m) > 0 {
							matches = m
							break
						}
					}
					slices.Sort(matches)
					for _, m := range matches {
						out = append(out, visit(m, depth+1)...)
					}
					continue
				}
				d.Block = expand(d.Block)
				out = append(out, d)
			}
			return out
		}
		return expand(ds)
	}
	for _, f := range files {
		rel, _ := filepath.Rel(root, f)
		if seen[rel] {
			continue
		}
		ds := visit(f, 0)
		if !mentionsTLS(ds) {
			continue
		}
		findings = append(findings, nginxFindings(ds, "", ssl)...)
	}
	return findings, problems, nil
}

// looksLikeNginx keeps other .conf files (sshd drop-ins, certbot renewal
// files) out of the nginx parser.
func looksLikeNginx(p string) bool {
	b, err := os.ReadFile(p)
	if err != nil || len(b) > 2<<20 {
		return false
	}
	s := string(b)
	for _, k := range []string{"server {", "server{", "http {", "http{", "ssl_", "upstream ", "location "} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return filepath.Base(p) == "nginx.conf"
}

func mentionsTLS(ds []*Directive) bool {
	for _, d := range ds {
		if strings.HasPrefix(d.Name, "ssl_") || (d.Name == "listen" && slices.Contains(d.Args, "ssl")) || mentionsTLS(d.Block) {
			return true
		}
	}
	return false
}

// nginxFindings walks http and server blocks; an ssl_ecdh_curve in a server
// overrides the one inherited from http.
func nginxFindings(ds []*Directive, ctx string, ssl OpenSSLVersion) []Finding {
	var out []Finding
	for _, d := range ds {
		switch {
		case d.Name == "ssl_ecdh_curve" && len(d.Args) == 1:
			out = append(out, nginxFinding(d, ctx, ssl))
		case d.Name == "http" || d.Name == "server" || d.Name == "stream":
			sub := d.Name
			if ctx != "" {
				sub = ctx + " > " + d.Name
			}
			for _, x := range d.Block {
				if x.Name == "server_name" && len(x.Args) > 0 {
					sub += " " + x.Args[0]
					break
				}
			}
			out = append(out, nginxFindings(d.Block, sub, ssl)...)
		}
	}
	return out
}

func nginxFinding(d *Directive, ctx string, ssl OpenSSLVersion) Finding {
	g := parseGroups(d.Args[0])
	f := Finding{Surface: "tls", Client: "nginx", File: d.File, Line: d.Line, Subject: strings.TrimSpace(ctx + " ssl_ecdh_curve"),
		Current: d.Args[0], Meta: map[string]string{"openssl": ssl.String(), "start": strconv.Itoa(d.Start), "end": strconv.Itoa(d.End)}}
	hasHybrid, unguarded, firstTierClassical := false, false, false
	for i, t := range g.Tiers {
		for j, n := range t {
			if isHybrid(n) {
				hasHybrid = true
				if !g.Guard[strings.ToLower(n)] {
					unguarded = true
				}
				if i == 0 && j > 0 {
					firstTierClassical = true
				}
			}
		}
	}
	switch {
	case !hasHybrid:
		f.Rule, f.Reason = "tls.groups.explicit-no-hybrid", "the list names no post-quantum hybrid group, so no client can negotiate one"
	case firstTierClassical || len(g.Tiers) == 1 && len(g.Tiers[0]) > 1:
		f.Rule, f.Reason = "tls.groups.single-tier", "hybrid and classical groups share one tier, so a client that sends a classical key share first gets classical key exchange"
	case unguarded:
		f.Rule, f.Reason = "tls.groups.hybrid-unguarded", "the hybrid is named without '?': on a host whose OpenSSL does not know it, nginx will not start"
	default:
		f.Status, f.Reason = Compliant, "hybrid first, in its own tier, guarded"
		f.finish()
		return f
	}
	f.Target = nginxTarget(g)
	switch {
	case ssl.AtLeast(3, 5):
		f.Status = Change
	case ssl.Known:
		f.Status = Blocked
		f.Reason += fmt.Sprintf("; nginx runs with OpenSSL %s, which has no ML-KEM and no tiered group lists: upgrade to an nginx built with OpenSSL 3.5 or later", ssl)
	default:
		f.Status = Assisted
		f.Check = "nginx -V 2>&1 | grep -o 'OpenSSL [0-9.]*'   # must show 3.5.0 or later on every host that loads this file"
	}
	f.finish()
	return f
}

// NginxEdit replaces the directive's argument, keeping the rest of the file.
func NginxEdit(root string, f Finding) (Edit, error) {
	b, err := os.ReadFile(filepath.Join(root, f.File))
	if err != nil {
		return Edit{}, err
	}
	src := string(b)
	start, _ := strconv.Atoi(f.Meta["start"])
	end, _ := strconv.Atoi(f.Meta["end"])
	if start < 0 || end > len(src) || start >= end || !strings.HasPrefix(src[start:], "ssl_ecdh_curve") {
		return Edit{}, fmt.Errorf("%s: directive moved since the scan", f.File)
	}
	after := src[:start] + "ssl_ecdh_curve " + f.Target + ";" + src[end:]
	return Edit{Path: f.File, Before: src, After: after}, nil
}
