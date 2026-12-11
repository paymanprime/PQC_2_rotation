package main

import (
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestBuild(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := map[string]string{
		"DATABASE_URL": "postgres://app:pw@db:5432/selfcheck", "PROBER_URL": "http://selfcheck.selfcheck-prod:9090",
		"BASE_URL": "https://check.example.com", "LINK_KEY": strings.Repeat("k", 40), "MAIL_FROM": "alerts@mail.check.example.com",
		"SES_CONFIG_SET": "selfcheck-prod", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/x", "DEADLINE": "2027-03-15T00:00:00Z",
	}
	s, err := build(func(k string) string { return env[k] }, log)
	if err != nil || s.Margin != 7 || s.Deadline.Day() != 15 || s.MailPerSecond != 10 {
		t.Fatalf("%+v %v", s, err)
	}
	_, err = build(func(k string) string {
		return map[string]string{"PROBER_URL": "https://x", "LINK_KEY": "short", "MAIL_FROM": "Alerts <a@b.c>", "DEADLINE": "soon", "MAIL_PER_SECOND": "-1"}[k]
	}, log)
	for _, name := range []string{"DATABASE_URL", "PROBER_URL", "BASE_URL", "LINK_KEY", "MAIL_FROM", "SES_CONFIG_SET", "DEADLINE", "MAIL_PER_SECOND", "AWS credentials"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
}
