package kex

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Go's default TLS groups include X25519MLKEM768 from Go 1.24, but only when
// the main module's go.mod says go 1.24 or later: GODEBUG defaults follow
// the go line, so a module that says go 1.23 gets tlsmlkem=0 even when built
// with a newer toolchain. Measured with Go 1.24.7 in the lab.

var (
	reGoLine   = regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)`)
	reGodebug  = regexp.MustCompile(`(?m)^godebug\s+(?:\(\s*)?([^)\n]*)`)
	reDebugDir = regexp.MustCompile(`(?m)^//go:debug\s+tlsmlkem=0\s*$`)
	reEnvMLKEM = regexp.MustCompile(`tlsmlkem=0`)
	reFromGo   = regexp.MustCompile(`(?mi)^FROM\s+(?:docker\.io/)?(?:library/)?golang:(\d+)\.(\d+)`)
)

var pqCurves = map[string]bool{"X25519MLKEM768": true, "SecP256r1MLKEM768": true, "SecP384r1MLKEM1024": true}

// GoModule reads go.mod: a go line below 1.24 without godebug tlsmlkem=1
// turns the hybrid off in every binary of the module. The toolchain must be
// 1.24 or later for the hybrid to exist at all; toolchain is the version
// from the module's Dockerfile, when one says FROM golang:X.Y.
func GoModule(rel, src string, toolchain [2]int) []Finding {
	m := reGoLine.FindStringSubmatch(src)
	if m == nil {
		return nil
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major > 1 || minor >= 24 {
		return nil
	}
	for _, g := range reGodebug.FindAllStringSubmatch(src, -1) {
		if strings.Contains(g[1], "tlsmlkem=1") {
			return nil
		}
	}
	line := strings.Count(src[:strings.Index(src, m[0])], "\n") + 1
	f := Finding{Surface: "tls", Client: "go-mod", File: rel, Line: line, Subject: "go " + m[1] + "." + m[2],
		Rule: "go.mod.tlsmlkem-default-off", Current: "go " + m[1] + "." + m[2], Target: "godebug tlsmlkem=1",
		Reason: "GODEBUG defaults follow the go line: below go 1.24 the hybrid group is off in every binary of this module"}
	switch {
	case toolchain[0] == 0:
		f.Status, f.Check = Assisted, "go version   # in the image that builds this module: must be go1.24 or later"
	case toolchain[0] == 1 && toolchain[1] < 24:
		f.Status = Blocked
		f.Reason += fmt.Sprintf("; the build uses Go %d.%d, which has no hybrid: upgrade the toolchain to 1.24 or later first", toolchain[0], toolchain[1])
	default:
		f.Status = Change
	}
	f.finish()
	return []Finding{f}
}

// GoModuleEdit adds the godebug line. It changes one default only, unlike
// raising the go line, which would change every default introduced since.
func GoModuleEdit(root string, f Finding) (Edit, error) {
	b, err := os.ReadFile(filepath.Join(root, f.File))
	if err != nil {
		return Edit{}, err
	}
	src := string(b)
	loc := reGoLine.FindStringIndex(src)
	eol := strings.Index(src[loc[1]:], "\n")
	at := len(src)
	if eol >= 0 {
		at = loc[1] + eol + 1
	}
	after := src[:at] + "\ngodebug tlsmlkem=1\n" + src[at:]
	if eol < 0 {
		after = src + "\n\ngodebug tlsmlkem=1\n"
	}
	return Edit{Path: f.File, Before: src, After: after}, nil
}

// GoSource finds tls.Config literals whose CurvePreferences omit every
// hybrid group, and //go:debug tlsmlkem=0 directives.
func GoSource(rel, src string) []Finding {
	var out []Finding
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	tlsName := ""
	for _, im := range file.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p == "crypto/tls" {
			tlsName = "tls"
			if im.Name != nil {
				tlsName = im.Name.Name
			}
		}
	}
	for _, loc := range reDebugDir.FindAllStringIndex(src, -1) {
		f := Finding{Surface: "tls", Client: "go-godebug", File: rel, Line: strings.Count(src[:loc[0]], "\n") + 1,
			Subject: "//go:debug tlsmlkem=0", Rule: "go.godebug.tlsmlkem-off", Current: "tlsmlkem=0", Target: "(removed)",
			Status: Change, Reason: "the directive turns the hybrid group off in this binary",
			Meta: map[string]string{"start": strconv.Itoa(loc[0]), "end": strconv.Itoa(loc[1])}}
		f.finish()
		out = append(out, f)
	}
	if tlsName == "" || tlsName == "_" {
		return out
	}
	ast.Inspect(file, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		if id, ok := kv.Key.(*ast.Ident); !ok || id.Name != "CurvePreferences" {
			return true
		}
		lit, ok := kv.Value.(*ast.CompositeLit)
		if !ok {
			return true
		}
		var names []string
		for _, e := range lit.Elts {
			if sel, ok := e.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == tlsName {
					names = append(names, sel.Sel.Name)
					if pqCurves[sel.Sel.Name] {
						return true
					}
				}
			}
		}
		pos := fset.Position(lit.Lbrace)
		f := Finding{Surface: "tls", Client: "go-source", File: rel, Line: pos.Line, Subject: "CurvePreferences",
			Rule: "go.tls.curves-no-hybrid", Current: strings.Join(names, ", "), Target: tlsName + ".X25519MLKEM768 first",
			Status: Change, Reason: "an explicit curve list without a hybrid group replaces Go's default, which includes one",
			Meta: map[string]string{"lbrace": strconv.Itoa(pos.Offset), "tls": tlsName}}
		f.finish()
		out = append(out, f)
		return true
	})
	return out
}

// GoSourceEdit inserts the hybrid at the head of the list, or deletes the
// //go:debug line. Go ignores the order of CurvePreferences, so membership
// is what counts; putting it first states intent to a reader.
func GoSourceEdit(root string, f Finding) (Edit, error) {
	b, err := os.ReadFile(filepath.Join(root, f.File))
	if err != nil {
		return Edit{}, err
	}
	src := string(b)
	switch f.Client {
	case "go-source":
		at, _ := strconv.Atoi(f.Meta["lbrace"])
		if at >= len(src) || src[at] != '{' {
			return Edit{}, fmt.Errorf("%s: list moved since the scan", f.File)
		}
		return Edit{f.File, src, src[:at+1] + f.Meta["tls"] + ".X25519MLKEM768, " + src[at+1:]}, nil
	case "go-godebug":
		start, _ := strconv.Atoi(f.Meta["start"])
		end, _ := strconv.Atoi(f.Meta["end"])
		if end < len(src) && src[end] == '\n' {
			end++
		}
		return Edit{f.File, src, src[:start] + src[end:]}, nil
	}
	return Edit{}, fmt.Errorf("no edit for %s", f.Client)
}

// GoEnv finds GODEBUG settings that turn the hybrid off in Dockerfiles and
// Kubernetes manifests.
func GoEnv(rel, src string) []Finding {
	var out []Finding
	sc := bufio.NewScanner(strings.NewReader(src))
	for n := 1; sc.Scan(); n++ {
		l := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue // a comment in a Dockerfile or YAML file sets nothing
		}
		if strings.Contains(l, "GODEBUG") && reEnvMLKEM.MatchString(l) || (strings.Contains(l, "value:") && reEnvMLKEM.MatchString(l)) {
			f := Finding{Surface: "tls", Client: "go-env", File: rel, Line: n, Subject: "GODEBUG", Rule: "go.env.tlsmlkem-off",
				Current: strings.TrimSpace(l), Target: "tlsmlkem=0 removed", Status: Change,
				Reason: "GODEBUG=tlsmlkem=0 turns the hybrid group off at run time", Meta: map[string]string{"line": strconv.Itoa(n)}}
			f.finish()
			out = append(out, f)
		}
	}
	return out
}

// GoEnvEdit removes tlsmlkem=0 from the comma-separated GODEBUG value on the
// line; if it was the only setting, the value becomes empty.
func GoEnvEdit(root string, f Finding) (Edit, error) {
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
	for _, s := range []string{"tlsmlkem=0,", ",tlsmlkem=0", "tlsmlkem=0"} {
		if strings.Contains(l, s) {
			l = strings.Replace(l, s, "", 1)
			break
		}
	}
	lines[n-1] = l
	return Edit{f.File, src, strings.Join(lines, "")}, nil
}

// DockerGoVersion returns X.Y from the first FROM golang:X.Y line.
func DockerGoVersion(src string) [2]int {
	m := reFromGo.FindStringSubmatch(src)
	if m == nil {
		return [2]int{}
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return [2]int{a, b}
}
