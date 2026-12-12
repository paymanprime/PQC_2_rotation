package main

import (
	"bytes"
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/pgtest"
	"github.com/paymanprime/rotation_pqc/internal/schema"
)

func TestCommands(t *testing.T) {
	db, dsn := pgtest.New(t)
	u, _ := url.Parse(dsn)
	role := "app_" + strings.TrimPrefix(u.Path, "/t_")
	t.Cleanup(func() { db.Exec(`DROP OWNED BY ` + role); db.Exec(`DROP ROLE IF EXISTS ` + role) })
	env := map[string]string{"DATABASE_URL": dsn, "APP_ROLE": role, "APP_PASSWORD": "a-long-test-password-123"}
	getenv := func(k string) string { return env[k] }
	do := func(want int, args ...string) string {
		var out, errb bytes.Buffer
		if code := run(args, getenv, &out, &errb); code != want {
			t.Fatalf("migrate %v: exit %d\n%s%s", args, code, out.String(), errb.String())
		}
		return out.String() + errb.String()
	}
	if out := do(0); !strings.Contains(out, "no pending migrations") || !strings.Contains(out, "role "+role) {
		t.Fatalf("apply:\n%s", out)
	}
	ms, _ := schema.Migrations()
	if out := do(0, "status"); strings.Count(out, "applied") != len(ms) || !strings.Contains(out, "006_stage4  applied") {
		t.Fatalf("status:\n%s", out)
	}
	do(0, "optout", "add", "example.net", "owner", "asked", "on", "20", "Jan")
	if out := do(0, "optout", "list"); strings.TrimSpace(out) != "example.net" {
		t.Fatalf("list: %q", out)
	}
	var reason string
	db.QueryRowContext(context.Background(), `SELECT reason FROM optout_domains`).Scan(&reason)
	if reason != "owner asked on 20 Jan" {
		t.Fatalf("reason %q", reason)
	}
	do(0, "optout", "remove", "example.net")
	do(1, "optout", "remove", "example.net")
	do(1, "optout", "add", "example.net") // no reason
	do(1, "nonsense")
	delete(env, "APP_PASSWORD")
	if out := do(1); !strings.Contains(out, "APP_PASSWORD") {
		t.Fatalf("missing password: %s", out)
	}
}
