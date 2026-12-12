package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/auditlog"
	"github.com/paymanprime/rotation_pqc/internal/pgtest"
	"github.com/paymanprime/rotation_pqc/internal/pqhpke"
	"github.com/paymanprime/rotation_pqc/internal/scim"
)

// TestAuditLogStore: the chain in PostgreSQL. A position cursor reads
// every event once while events are appended; the database refuses a gap,
// a wrong link and an action off the list; the services cannot edit it;
// an export from it opens with the customer's key.
func TestAuditLogStore(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	b, _ := d.RegisterInstallation(ctx, 2, "globex", 2)
	now := time.Date(2027, 11, 2, 9, 0, 0, 0, time.UTC)
	ev := func(i int) auditlog.Event {
		return auditlog.Event{Actor: Actor("dana@acme.example"), Action: "auth.signin", IP: fmt.Sprintf("198.51.100.%d", i)}
	}
	for i := 1; i <= 250; i++ {
		if _, err := d.Audit(ctx, a, now.Add(time.Duration(i)*time.Second), ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Audit(ctx, a, now, auditlog.Event{Actor: Actor("x"), Action: "sso.renamed"}); err == nil {
		t.Fatal("an action off the list was recorded")
	}
	d.Audit(ctx, b, now, ev(1))
	seen, after := map[int]bool{}, 0
	for page := 0; ; page++ {
		es, _, err := d.AuditPage(ctx, a, after, 100)
		if err != nil {
			t.Fatal(err)
		}
		if page == 1 { // an event appended while the client pages
			d.Audit(ctx, a, now.Add(time.Hour), ev(251))
		}
		if len(es) == 0 {
			break
		}
		for _, e := range es {
			if seen[e.Seq] {
				t.Fatalf("event %d read twice", e.Seq)
			}
			seen[e.Seq] = true
			after = e.Seq
		}
	}
	if len(seen) != 251 {
		t.Fatalf("read %d events, want 251", len(seen))
	}
	if es, last, _ := d.AuditPage(ctx, b, 0, 10); len(es) != 1 || last != 1 {
		t.Fatalf("tenant B's log: %d events, last %d", len(es), last)
	}

	// The database guards the chain, not the application.
	tx, _ := pg.App.BeginTx(ctx, nil)
	tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, a)
	if _, err := tx.Exec(`UPDATE audit_event SET action = 'x' WHERE seq = 1`); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("the services edited the audit log: %v", err)
	}
	tx.Rollback()
	tx, _ = pg.App.BeginTx(ctx, nil)
	tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, a)
	if _, err := tx.Exec(`INSERT INTO audit_event (tenant_id, seq, action, at, line, prev, hash) VALUES ($1, 300, 'auth.signin', now(), 'l', decode(repeat('00', 32), 'hex'), sha256(decode(repeat('00', 32), 'hex') || 'l'::bytea))`, a); err == nil {
		t.Fatal("a gap was accepted")
	}
	tx.Rollback()

	k, _ := pqhpke.GenerateKey()
	prev, lines, err := d.AuditRange(ctx, a, 11, 30)
	if err != nil {
		t.Fatal(err)
	}
	blob, m, err := auditlog.ExportBatch(a, 11, prev, lines, k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	got, err := auditlog.Open(k.Seed(), m, blob)
	if err != nil || len(got) != 20 {
		t.Fatalf("export from the database: %d lines, %v", len(got), err)
	}
	if seq, head, _ := d.AuditHead(ctx, a); seq != 251 || head == [32]byte{} {
		t.Fatalf("head %d", seq)
	}
}

// TestSCIMStore: the SCIM endpoint over PostgreSQL. Tokens open one
// tenant; user names are unique per tenant ignoring case; a deactivation
// revokes the person's API tokens and ends their sign-in in the same
// request; the member group decides the role.
func TestSCIMStore(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	b, _ := d.RegisterInstallation(ctx, 2, "globex", 2)
	now := time.Now()
	sso := SSOConnection{Issuer: "https://idp.acme.example", ClientID: "c", SecretSealed: []byte{1}, AllowedDomains: []string{"acme.example"}, ChangedBy: "github:alice"}
	d.SetSSO(ctx, a, sso, now)
	// Before SCIM, a first sign-in is a viewer.
	if role, err := d.SignedIn(ctx, a, sso.Issuer, "sub-dana", "dana@acme.example", now); err != nil || role != "viewer" {
		t.Fatalf("before SCIM: %q %v", role, err)
	}
	tokA, err := d.EnableSCIM(ctx, a, "Autopilot members", "github:alice", now)
	if err != nil {
		t.Fatal(err)
	}
	tokB, _ := d.EnableSCIM(ctx, b, "Autopilot members", "github:bob", now)
	srv := httptest.NewServer(&scim.Handler{Backend: SCIMBackend{DB: d}})
	defer srv.Close()
	do := func(tok, method, path, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, srv.URL+"/scim/v2"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		return r.StatusCode, m
	}
	// With SCIM on, someone the directory does not list cannot sign in.
	if _, err := d.SignedIn(ctx, a, sso.Issuer, "sub-dana", "dana@acme.example", now); err != ErrNotProvisioned {
		t.Fatalf("unprovisioned sign-in: %v", err)
	}
	code, u := do(tokA, "POST", "/Users", `{"userName":"Dana@Acme.example","emails":[{"value":"dana@acme.example"}]}`)
	if code != 201 {
		t.Fatal(code, u)
	}
	dana := u["id"].(string)
	if c, _ := do(tokA, "POST", "/Users", `{"userName":"dana@acme.EXAMPLE"}`); c != 409 {
		t.Fatalf("a name differing only in case: %d", c)
	}
	if c, _ := do(tokB, "POST", "/Users", `{"userName":"dana@acme.example"}`); c != 201 {
		t.Fatalf("the same name in another tenant: %d", c)
	}
	if c, l := do(tokB, "GET", "/Users/"+dana, ""); c != 404 {
		t.Fatalf("tenant B read A's user: %d %v", c, l)
	}
	if c, _ := do("scim_wrong", "GET", "/Users", ""); c != 401 {
		t.Fatal("a wrong token", c)
	}
	role, err := d.SignedIn(ctx, a, sso.Issuer, "sub-dana", "dana@acme.example", now)
	if err != nil || role != "viewer" {
		t.Fatalf("provisioned, not in the group: %q %v", role, err)
	}
	_, g := do(tokA, "POST", "/Groups", `{"displayName":"Autopilot members","members":[{"value":"`+dana+`"}]}`)
	if r, _ := d.SSORole(ctx, a, sso.Issuer, "sub-dana"); r != "member" {
		t.Fatalf("in the member group: %q", r)
	}
	_, tok, _ := d.CreateAPIToken(ctx, a, "siem", "audit:read", "dana@acme.example", now)
	if tn, _, err := d.APITokenTenant(ctx, tok, "audit:read"); err != nil || tn != a {
		t.Fatal("api token", err)
	}
	// Entra's default deactivation: the token is revoked and the sign-in
	// ends in the same request.
	if c, _ := do(tokA, "PATCH", "/Users/"+dana, `{"Operations":[{"op":"Replace","path":"active","value":"False"}]}`); c != 200 {
		t.Fatal("deactivate", c)
	}
	if _, _, err := d.APITokenTenant(ctx, tok, "audit:read"); err != ErrNotFound {
		t.Fatalf("the API token outlived its owner: %v", err)
	}
	if _, err := d.SSORole(ctx, a, sso.Issuer, "sub-dana"); err != ErrNotFound {
		t.Fatalf("a deactivated person still has a role: %v", err)
	}
	// Okta's member removal by path, after reactivation: back to viewer.
	do(tokA, "PATCH", "/Users/"+dana, `{"Operations":[{"op":"replace","value":{"active":true}}]}`)
	if c, _ := do(tokA, "PATCH", "/Groups/"+g["id"].(string), `{"Operations":[{"op":"remove","path":"members[value eq \"`+dana+`\"]"}]}`); c != 204 {
		t.Fatal("member removal", c)
	}
	if r, _ := d.SSORole(ctx, a, sso.Issuer, "sub-dana"); r != "viewer" {
		t.Fatalf("after removal from the group: %q", r)
	}
	// A request that fails part-way leaves nothing behind.
	if c, _ := do(tokA, "PATCH", "/Users/"+dana, `{"Operations":[{"op":"replace","path":"externalId","value":"x"},{"op":"replace","path":"active","value":"maybe"}]}`); c != 400 {
		t.Fatal("bad patch", c)
	}
	if _, m := do(tokA, "GET", "/Users/"+dana, ""); m["externalId"] != nil {
		t.Fatal("a partial patch was applied")
	}
	if c, _ := do(tokA, "DELETE", "/Users/"+dana, ""); c != 204 {
		t.Fatal("delete", c)
	}
	es, _, _ := d.AuditPage(ctx, a, 0, 100)
	var actions []string
	for _, e := range es {
		actions = append(actions, e.Action)
	}
	want := "sso.connection_changed settings.changed scim.user_created member.role_changed settings.changed auth.session_ended scim.user_deactivated scim.user_reactivated member.role_changed auth.session_ended scim.user_deleted"
	if strings.Join(actions, " ") != want {
		t.Fatalf("audit:\n%s\nwant\n%s", strings.Join(actions, " "), want)
	}
	// Revoking the provisioning tokens shuts the endpoint for the tenant.
	d.RevokeSCIMTokens(ctx, a, "github:alice", now)
	if c, _ := do(tokA, "GET", "/Users", ""); c != 401 {
		t.Fatal("a revoked token", c)
	}
}

// TestCellsAndKeys: dedicated cells are regions too, a bare "ded-" is not;
// a customer key must be a key ARN; a key's outage is recorded once.
func TestCellsAndKeys(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	if _, err := pg.Owner.Exec(`INSERT INTO tenant (name, region) VALUES ('big', 'ded-bigco')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Owner.Exec(`INSERT INTO tenant (name, region) VALUES ('x', 'ded-')`); err == nil {
		t.Fatal("a cell with no name")
	}
	if _, err := d.SetDirectory(ctx, "tenant:"+a, "ded-bigco"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := d.SetCMK(ctx, a, "arn:aws:kms:us-east-1:111122223333:alias/mine", "github:alice", now); err == nil {
		t.Fatal("an alias was accepted")
	}
	arn := "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	if err := d.SetCMK(ctx, a, arn, "github:alice", now); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		d.SetCMKState(ctx, a, "unavailable", now)
	}
	d.SetCMKState(ctx, a, "ok", now)
	es, _, _ := d.AuditPage(ctx, a, 0, 100)
	var actions []string
	for _, e := range es {
		actions = append(actions, e.Action)
	}
	if strings.Join(actions, " ") != "cmk.key_configured cmk.key_unavailable cmk.key_restored" {
		t.Fatalf("key events: %v", actions)
	}
}
