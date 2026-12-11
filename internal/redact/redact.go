// Package redact removes strings that look like credentials from text that
// leaves a scan: diffs in evidence records, pull-request bodies and logs. It
// errs towards removing too much; a redaction is marked so a reviewer knows
// something was there.
package redact

import "regexp"

type rule struct {
	name string
	re   *regexp.Regexp
	repl string
}

var rules = []rule{
	{"private-key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), "[REDACTED: private key]"},
	{"aws-access-key-id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), "[REDACTED: AWS key id]"},
	{"github-token", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b`), "[REDACTED: GitHub token]"},
	{"slack-token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), "[REDACTED: Slack token]"},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "[REDACTED: JWT]"},
	{"assignment", regexp.MustCompile(`(?i)\b((?:aws_)?secret(?:_access)?(?:_key)?|password|passwd|pwd|token|api[_-]?key|client_secret|private_key)\b(\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|[^\s"',;]+)`), "${1}${2}[REDACTED]"},
}

// String returns s with credentials replaced, and how many were replaced.
func String(s string) (string, int) {
	n := 0
	for _, r := range rules {
		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			n++
			return r.re.ReplaceAllString(m, r.repl)
		})
	}
	return s, n
}
