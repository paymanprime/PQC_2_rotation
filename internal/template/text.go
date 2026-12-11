package template

import (
	"regexp"
	"strings"
)

// text holds a file as lines, remembering its line ending and whether it
// ended with one, so an edit changes only the lines it means to.
type text struct {
	lines    []string
	eol      string
	trailing bool
}

func parse(s string) *text {
	t := &text{eol: "\n"}
	if strings.Contains(s, "\r\n") {
		t.eol = "\r\n"
	}
	t.trailing = strings.HasSuffix(s, "\n")
	s = strings.TrimSuffix(s, t.eol)
	if s == "" && !t.trailing {
		return t
	}
	t.lines = strings.Split(s, t.eol)
	return t
}

func (t *text) String() string {
	s := strings.Join(t.lines, t.eol)
	if t.trailing {
		s += t.eol
	}
	return s
}

// set replaces line n (1-based).
func (t *text) set(n int, s string) { t.lines[n-1] = s }

// insertAfter inserts lines after line n (0 inserts at the top).
func (t *text) insertAfter(n int, ls ...string) {
	out := append([]string{}, t.lines[:n]...)
	out = append(out, ls...)
	t.lines = append(out, t.lines[n:]...)
}

func indentOf(s string) string { return s[:len(s)-len(strings.TrimLeft(s, " \t"))] }

// replaceValue keeps the indentation and key of a "key<sep>value" line.
var reKV = regexp.MustCompile(`^(\s*[A-Za-z_.\-]+\s*[:=]\s*)(['"]?)([^'"#\s]*)(['"]?)(.*)$`)

func replaceValue(line, value string) string {
	m := reKV.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	return m[1] + m[2] + value + m[4] + m[5]
}
