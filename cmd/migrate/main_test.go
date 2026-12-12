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
	// Stage 5: the region is recorded once; a GitLab-only tenant and its
	// identity provider are set up by the operator.
	env["AUTOPILOT_REGION"] = "eu"
	if out := do(0); !strings.Contains(out, "region eu") {
		t.Fatalf("region: %s", out)
	}
	env["AUTOPILOT_REGION"] = "us"
	if out := do(1); !strings.Contains(out, "serves region eu") {
		t.Fatalf("region changed: %s", out)
	}
	delete(env, "AUTOPILOT_REGION")
	out := do(0, "tenant", "add", "Initech")
	id := strings.Fields(out)[1]
	var reg, dir string
	db.QueryRow(`SELECT region FROM tenant WHERE id = $1`, id).Scan(&reg)
	db.QueryRow(`SELECT region FROM region_directory WHERE key = $1`, "tenant:"+id).Scan(&dir)
	if reg != "eu" || dir != "eu" {
		t.Fatalf("tenant region %q, directory %q", reg, dir)
	}
	do(1, "sso", "set", id, "https://login.initech.example", "autopilot", "initech.example") // no keys
	env["DATA_KEYS"] = "k1:" + strings.Repeat("A", 43) + "="
	do(1, "sso", "set", id, "https://login.initech.example", "autopilot", "initech.example") // no secret
	env["SSO_CLIENT_SECRET"] = "s3cret"
	do(0, "sso", "set", id, "https://login.initech.example", "autopilot", "initech.example")
	do(0, "sso", "enforce", id, "on")
	var on bool
	db.QueryRow(`SELECT enforced FROM sso_connection WHERE tenant_id = $1`, id).Scan(&on)
	if !on {
		t.Fatal("enforcement not on")
	}
	do(1, "sso", "enforce", id, "maybe")
	// Stage 6: support access is recorded in the tenant's own audit log,
	// with a ticket, as the company's staff (SUP-1).
	if out := do(0, "support", "access", id, "SUP-1042", "bob", "customer", "asked", "why", "a", "scan", "stopped"); !strings.Contains(out, "support.access recorded") {
		t.Fatalf("support: %s", out)
	}
	do(1, "support", "access", id, "no ticket", "bob", "x")
	do(1, "support", "access", id, "SUP-1", "bob")
	var line string
	tx, _ := db.Begin()
	tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, id)
	tx.QueryRow(`SELECT line FROM audit_event WHERE action = 'support.access'`).Scan(&line)
	tx.Rollback()
	if !strings.Contains(line, `"kind":"support"`) || !strings.Contains(line, `"id":"staff:bob"`) || !strings.Contains(line, `"ticket":"SUP-1042"`) {
		t.Fatalf("support event: %s", line)
	}
	delete(env, "APP_PASSWORD")
	if out := do(1); !strings.Contains(out, "APP_PASSWORD") {
		t.Fatalf("missing password: %s", out)
	}
}
