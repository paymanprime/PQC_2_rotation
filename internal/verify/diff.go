package verify

import (
	"fmt"
	"strings"
)

// Unified returns a unified diff of a and b with three lines of context,
// from a longest-common-subsequence alignment. Configuration files are
// small, so the quadratic table is fine.
func Unified(path, a, b string) string {
	x, y := splitKeep(a), splitKeep(b)
	n, m := len(x), len(y)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	type op struct {
		kind byte // ' ', '-', '+'
		text string
		ai   int
		bi   int
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			ops = append(ops, op{' ', x[i], i, j})
			i, j = i+1, j+1
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, op{'-', x[i], i, j}) // deletions before insertions, as diff(1) prints them
			i++
		default:
			ops = append(ops, op{'+', y[j], i, j})
			j++
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n", path, path)
	for k := 0; k < len(ops); {
		if ops[k].kind == ' ' {
			k++
			continue
		}
		start := max(k-3, 0)
		end := k
		for end < len(ops) {
			if ops[end].kind != ' ' {
				end++
				continue
			}
			run := 0
			for end+run < len(ops) && ops[end+run].kind == ' ' {
				run++
			}
			if end+run == len(ops) || run > 6 {
				end = min(end+3, len(ops))
				break
			}
			end += run
		}
		la, lb := 0, 0
		for _, o := range ops[start:end] {
			if o.kind != '+' {
				la++
			}
			if o.kind != '-' {
				lb++
			}
		}
		// An empty side starts at the line before the hunk, as diff(1) prints it.
		sa, sbi := ops[start].ai+1, ops[start].bi+1
		if la == 0 {
			sa--
		}
		if lb == 0 {
			sbi--
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", sa, la, sbi, lb)
		for _, o := range ops[start:end] {
			sb.WriteByte(o.kind)
			sb.WriteString(strings.TrimSuffix(o.text, "\n"))
			sb.WriteByte('\n')
			if !strings.HasSuffix(o.text, "\n") {
				sb.WriteString("\\ No newline at end of file\n")
			}
		}
		k = end
	}
	return sb.String()
}

// Changed counts removed and added lines.
func Changed(a, b string) (removed, added int) {
	d := Unified("x", a, b)
	for _, l := range strings.Split(d, "\n")[2:] {
		switch {
		case strings.HasPrefix(l, "\\"):
		case strings.HasPrefix(l, "-"):
			removed++
		case strings.HasPrefix(l, "+"):
			added++
		}
	}
	return
}

func splitKeep(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.SplitAfter(s, "\n")
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}
