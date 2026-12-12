package planner

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var reHunk = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// Apply applies a unified diff to files (path -> content). Every context
// and removed line must match exactly; anything else is an error, so a
// model cannot change what it did not show. It returns the new contents
// of the files the diff touches.
func Apply(files map[string]string, diff string) (map[string]string, error) {
	out := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(diff, "\r\n", "\n"), "\n")
	i := 0
	for i < len(lines) {
		if !strings.HasPrefix(lines[i], "--- ") {
			i++
			continue
		}
		if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "+++ ") {
			return nil, fmt.Errorf("line %d: --- without +++", i+1)
		}
		from, to := strings.Fields(lines[i][4:]), strings.Fields(lines[i+1][4:])
		if len(from) == 0 || len(to) == 0 {
			return nil, fmt.Errorf("line %d: file header without a path", i+1)
		}
		path := strings.TrimPrefix(to[0], "b/")
		if p := strings.TrimPrefix(from[0], "a/"); p != path {
			return nil, fmt.Errorf("diff renames %s to %s", p, path)
		}
		src, ok := out[path]
		if !ok {
			if src, ok = files[path]; !ok {
				return nil, fmt.Errorf("diff touches %s, which was not given", path)
			}
		}
		old := strings.SplitAfter(src, "\n")
		if len(old) > 0 && old[len(old)-1] == "" {
			old = old[:len(old)-1]
		}
		var res []string
		pos := 0 // next line of old to copy
		i += 2
		for i < len(lines) && strings.HasPrefix(lines[i], "@@") {
			m := reHunk.FindStringSubmatch(lines[i])
			if m == nil {
				return nil, fmt.Errorf("line %d: bad hunk header", i+1)
			}
			start, _ := strconv.Atoi(m[1])
			oldN, newN := 1, 1
			if m[2] != "" {
				oldN, _ = strconv.Atoi(m[2])
			}
			if m[4] != "" {
				newN, _ = strconv.Atoi(m[4])
			}
			if start > 0 && oldN > 0 {
				start-- // "-l,0" inserts after line l; otherwise l is the first line
			}
			if start < pos || start > len(old) {
				return nil, fmt.Errorf("%s: hunk at line %d out of order", path, start+1)
			}
			res = append(res, old[pos:start]...)
			pos = start
			i++
			for oldN > 0 || newN > 0 {
				if i >= len(lines) {
					return nil, fmt.Errorf("%s: hunk ends early", path)
				}
				l := lines[i]
				i++
				if l == `\ No newline at end of file` {
					continue
				}
				if l == "" { // a blank context line written without its space
					l = " "
				}
				switch l[0] {
				case ' ', '-':
					if pos >= len(old) || strings.TrimSuffix(old[pos], "\n") != l[1:] {
						return nil, fmt.Errorf("%s:%d: context does not match", path, pos+1)
					}
					if l[0] == ' ' {
						res = append(res, old[pos])
						newN--
					}
					oldN--
					pos++
				case '+':
					res = append(res, l[1:]+"\n")
					newN--
				default:
					return nil, fmt.Errorf("%s: unexpected line %q", path, l)
				}
			}
			if oldN < 0 || newN < 0 {
				return nil, fmt.Errorf("%s: hunk longer than its header says", path)
			}
		}
		res = append(res, old[pos:]...)
		out[path] = strings.Join(res, "")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no file changes in the answer")
	}
	return out, nil
}

// ExtractDiff takes a model's answer and returns the diff in it: the body
// of a ```diff block if there is one, otherwise the text from the first
// "--- " line. Prose around the diff is dropped, never applied.
func ExtractDiff(answer string) string {
	if i := strings.Index(answer, "```diff"); i >= 0 {
		rest := answer[i+len("```diff"):]
		if j := strings.Index(rest, "```"); j >= 0 {
			return strings.TrimLeft(rest[:j], "\n")
		}
	}
	if i := strings.Index(answer, "--- "); i >= 0 {
		return answer[i:]
	}
	return ""
}
