// Package yamlite reads the subset of YAML that configuration files for
// cert-manager, Traefik and CloudFormation use for the keys we need: nested
// mappings, scalars, comments, sequences of mappings, and multiple documents.
// It records the line of every key so templates can edit in place. Anything
// it cannot read (anchors, flow mappings it does not understand, block
// scalars) is skipped, never guessed: a key that is not found is reported as
// unknown by the collector.
package yamlite

import "strings"

// Node is a mapping entry or a sequence item.
type Node struct {
	Key      string // "-" for a sequence item
	Value    string // scalar value, unquoted; empty for a container
	Line     int    // 1-based line of the key
	Indent   int    // column of the key
	Children []*Node
}

// Get follows a dotted path of mapping keys from n.
func (n *Node) Get(path ...string) *Node {
	cur := n
	for _, k := range path {
		var next *Node
		for _, c := range cur.Children {
			if c.Key == k {
				next = c
				break
			}
		}
		if next == nil {
			return nil
		}
		cur = next
	}
	return cur
}

// Str is the scalar at path, or "".
func (n *Node) Str(path ...string) string {
	if c := n.Get(path...); c != nil {
		return c.Value
	}
	return ""
}

// Items returns the sequence items under n.
func (n *Node) Items() []*Node {
	var out []*Node
	for _, c := range n.Children {
		if c.Key == "-" {
			out = append(out, c)
		}
	}
	return out
}

// Parse returns one root per document.
func Parse(src string) []*Node {
	var docs []*Node
	root := &Node{Indent: -1}
	stack := []*Node{root}
	inBlockScalar, blockIndent := false, 0
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		line := stripComment(raw)
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if inBlockScalar {
			if trimmed == "" || indent > blockIndent {
				continue
			}
			inBlockScalar = false
		}
		if trimmed == "" {
			continue
		}
		if trimmed == "---" || strings.HasPrefix(trimmed, "--- ") {
			if len(root.Children) > 0 {
				docs = append(docs, root)
			}
			root = &Node{Indent: -1}
			stack = []*Node{root}
			continue
		}
		// A sequence item "- key: value" opens an item node at the dash's
		// column; its first key sits two columns further in.
		isItem := strings.HasPrefix(trimmed, "- ") || trimmed == "-"
		for len(stack) > 1 && stack[len(stack)-1].Indent >= indent {
			if isItem && stack[len(stack)-1].Indent == indent && stack[len(stack)-1].Key != "-" {
				break
			}
			stack = stack[:len(stack)-1]
		}
		parent := stack[len(stack)-1]
		if isItem {
			item := &Node{Key: "-", Line: i + 1, Indent: indent}
			parent.Children = append(parent.Children, item)
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			stack = append(stack, item)
			if rest == "" {
				continue
			}
			k, v, ok := splitKV(rest)
			if !ok {
				item.Value = unquote(rest)
				continue
			}
			child := &Node{Key: k, Value: unquote(v), Line: i + 1, Indent: indent + 2}
			item.Children = append(item.Children, child)
			if v == "" {
				stack = append(stack, child)
			}
			continue
		}
		k, v, ok := splitKV(trimmed)
		if !ok {
			continue
		}
		n := &Node{Key: k, Value: unquote(v), Line: i + 1, Indent: indent}
		if v == "|" || v == ">" || strings.HasPrefix(v, "|") || strings.HasPrefix(v, ">") {
			n.Value, inBlockScalar, blockIndent = "", true, indent
		}
		parent.Children = append(parent.Children, n)
		if v == "" {
			stack = append(stack, n)
		}
	}
	if len(root.Children) > 0 {
		docs = append(docs, root)
	}
	return docs
}

func splitKV(s string) (string, string, bool) {
	// The key ends at the first ": " (or a trailing ":") outside quotes.
	inQ := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQ != 0:
			if c == inQ {
				inQ = 0
			}
		case c == '"' || c == '\'':
			inQ = c
		case c == ':' && (i == len(s)-1 || s[i+1] == ' '):
			return unquote(strings.TrimSpace(s[:i])), strings.TrimSpace(s[i+1:]), true
		}
	}
	return "", "", false
}

func stripComment(s string) string {
	inQ := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQ != 0:
			if c == inQ {
				inQ = 0
			}
		case c == '"' || c == '\'':
			inQ = c
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return strings.TrimRight(s[:i], " \t")
		}
	}
	return strings.TrimRight(s, " \t")
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}
