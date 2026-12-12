package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/pgtest"
)

// TestRegionAndDirectory: a tenant's region is fixed where it was made,
// and the directory keeps the first record.
func TestRegionAndDirectory(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	if r, err := d.TenantRegion(ctx, a); err != nil || r != "us" {
		t.Fatalf("default region %q %v", r, err)
	}
	if _, err := pg.Owner.Exec(`UPDATE tenant SET region = 'eu' WHERE id = $1`, a); err == nil || !strings.Contains(err.Error(), "region is fixed") {
		t.Fatalf("moved in place: %v", err)
	}
	if _, err := pg.Owner.Exec(`INSERT INTO tenant (name, region) VALUES ('x', 'ap')`); err == nil {
		t.Fatal("an unknown region was accepted")
	}
	if r, err := d.SetDirectory(ctx, "github:1", "us"); err != nil || r != "us" {
		t.Fatal(r, err)
	}
	if r, _ := d.SetDirectory(ctx, "github:1", "eu"); r != "us" {
		t.Fatalf("the directory was overwritten: %s", r)
	}
	if _, err := d.Directory(ctx, "github:2"); err != ErrNotFound {
		t.Fatal(err)
	}
	if _, err := d.SetDirectory(ctx, "aws:1", "us"); err == nil {
		t.Fatal("a key of an unknown kind was accepted")
	}
}

// TestSSOStore: pending sign-ins are single-use and bound to the browser;
// enforcement takes the tenant out of GitHub sign-in; access changes are
// chain records.
func TestSSOStore(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	b, _ := d.RegisterInstallation(ctx, 2, "globex", 2)
	now := time.Now()

	if _, err := d.SSO(ctx, a); err != ErrNotFound {
		t.Fatal(err)
	}
	c := SSOConnection{Issuer: "https://idp.acme.example", ClientID: "autopilot", SecretSealed: []byte{1, 2}, AllowedDomains: []string{"acme.example"}, ChangedBy: "github:alice"}
	if err := d.SetSSO(ctx, a, c, now); err != nil {
		t.Fatal(err)
	}
	c.Issuer = "http://idp.acme.example"
	if err := d.SetSSO(ctx, a, c, now); err == nil {
		t.Fatal("an http issuer was accepted")
	}
	got, err := d.SSO(ctx, a)
	if err != nil || got.Issuer != "https://idp.acme.example" || len(got.AllowedDomains) != 1 || got.Enforced {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := d.SSO(ctx, b); err != ErrNotFound {
		t.Fatal("tenant B saw A's provider")
	}

	if err := d.PutPending(ctx, a, "state-1", "browser-1", "n", "v"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.TakePending(ctx, "state-1", "browser-2"); err != ErrNotFound {
		t.Fatal("another browser took the sign-in")
	}
	p, err := d.TakePending(ctx, "state-1", "browser-1")
	if err != nil || p.Tenant != a || p.Nonce != "n" || p.Verifier != "v" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := d.TakePending(ctx, "state-1", "browser-1"); err != ErrNotFound {
		t.Fatal("a sign-in was taken twice")
	}
	d.PutPending(ctx, a, "state-old", "browser-1", "n", "v")
	pg.Owner.Exec(`UPDATE sso_pending SET created_at = now() - interval '11 minutes' WHERE state_hash = $1`, hash32("state-old"))
	if _, err := d.TakePending(ctx, "state-old", "browser-1"); err != ErrNotFound {
		t.Fatal("an expired sign-in was taken")
	}

	role, err := d.SignedIn(ctx, a, c.Issuer, "sub-1", "bob@acme.example", now)
	if err != nil || role != "viewer" {
		t.Fatalf("first sign-in %q %v", role, err)
	}
	if err := d.SetSSORole(ctx, a, c.Issuer, "sub-1", "admin", "x", now); err == nil {
		t.Fatal("an unknown role was accepted")
	}
	if err := d.SetSSORole(ctx, a, c.Issuer, "sub-1", "member", "github:alice", now); err != nil {
		t.Fatal(err)
	}
	if role, _ = d.SignedIn(ctx, a, c.Issuer, "sub-1", "bob@acme.example", now); role != "member" {
		t.Fatalf("role after grant %q", role)
	}
	if err := d.SetSSORole(ctx, b, c.Issuer, "sub-1", "member", "x", now); err != ErrNotFound {
		t.Fatalf("B changed A's person: %v", err)
	}

	ts, _ := d.TenantsForUser(ctx, 7, "alice", []int64{1, 2})
	if len(ts) != 2 {
		t.Fatalf("before enforcement: %v", ts)
	}
	if err := d.SetSSOEnforced(ctx, a, true, "sso:bob", now); err != nil {
		t.Fatal(err)
	}
	ts, _ = d.TenantsForUser(ctx, 7, "alice", []int64{1, 2})
	if len(ts) != 1 || ts[0].ID != b {
		t.Fatalf("after enforcement GitHub sign-in still opens: %v", ts)
	}
	if err := d.SetSSOEnforced(ctx, b, true, "x", now); err != ErrNotFound {
		t.Fatal(err)
	}
	// Setting the provider again turns enforcement off until a sign-in
	// through the new one turns it back on.
	c.Issuer = "https://idp2.acme.example"
	d.SetSSO(ctx, a, c, now)
	if got, _ = d.SSO(ctx, a); got.Enforced {
		t.Fatal("a new provider kept enforcement on")
	}

	var kinds []string
	d.InTenant(ctx, a, func(tx *sql.Tx) error {
		rows, _ := tx.Query(`SELECT kind FROM evidence_record ORDER BY seq`)
		defer rows.Close()
		for rows.Next() {
			var k string
			rows.Scan(&k)
			kinds = append(kinds, k)
		}
		return nil
	})
	n := 0
	for _, k := range kinds {
		if k == "access.change" {
			n++
		}
	}
	if n != 4 { // provider, role, enforcement, provider again
		t.Fatalf("access records: %v", kinds)
	}
}

// TestGitLabStore: connections are tenant-scoped, found from the webhook
// by id only, projects follow discovery, deliveries are processed once,
// and GitLab findings stay apart from GitHub ones.
func TestGitLabStore(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	b, _ := d.RegisterInstallation(ctx, 2, "globex", 2)
	now := time.Now()
	id, _ := d.NewGitLabID(ctx)
	c := GitLabConnection{ID: id, BaseURL: "https://gitlab.acme.example/api/v4", Namespace: "acme/platform", Kind: "group_token", TokenSealed: []byte{1}, CreatedBy: "github:alice"}
	if err := d.AddGitLabConnection(ctx, a, c); err != nil {
		t.Fatal(err)
	}
	c2 := c
	c2.ID, _ = d.NewGitLabID(ctx)
	if err := d.AddGitLabConnection(ctx, a, c2); err == nil || !strings.Contains(err.Error(), "already connected") {
		t.Fatalf("a second connection to the same group: %v", err)
	}
	c2.BaseURL = "http://gitlab.acme.example/api/v4"
	c2.Namespace = "acme/other"
	if err := d.AddGitLabConnection(ctx, a, c2); err == nil {
		t.Fatal("an http instance was accepted")
	}
	if tn, err := d.GitLabConnectionTenant(ctx, id); err != nil || tn != a {
		t.Fatalf("crossing point: %q %v", tn, err)
	}
	if _, err := d.GitLabConnectionTenant(ctx, "not-a-uuid"); err != ErrNotFound {
		t.Fatal(err)
	}
	if _, err := d.GitLabConnectionByID(ctx, b, id); err != ErrNotFound {
		t.Fatal("tenant B read A's connection")
	}
	exp := now.Add(40 * 24 * time.Hour).Truncate(time.Second)
	if err := d.GitLabConnected(ctx, a, id, "connected", "2 projects", []byte{9}, &exp); err != nil {
		t.Fatal(err)
	}
	got, _ := d.GitLabConnectionByID(ctx, a, id)
	if got.State != "connected" || len(got.HookSealed) != 1 || got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("%+v", got)
	}

	ps := []GitLabProject{{ID: 11, Path: "acme/platform/edge", DefaultBranch: "main", WebURL: "https://gitlab.acme.example/acme/platform/edge", HookID: 5},
		{ID: 12, Path: "acme/platform/api", DefaultBranch: "trunk", WebURL: "https://gitlab.acme.example/acme/platform/api"}}
	if err := d.UpsertGitLabProjects(ctx, a, id, ps, now); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertGitLabProjects(ctx, a, id, ps[:1], now); err != nil {
		t.Fatal(err)
	}
	all, _ := d.GitLabProjects(ctx, a)
	if len(all) != 2 || !all[0].Removed || all[1].Removed || all[1].HookID != 5 {
		t.Fatalf("projects %+v", all)
	}

	// A GitHub repository with the same number is a different thing.
	d.UpsertRepos(ctx, a, []Repo{{11, 1, "acme/infra", "main"}})
	d.SaveScan(ctx, a, 11, "gh", []Finding{finding("f-gh", "affected")}, now)
	if err := d.SaveScanFrom(ctx, a, "gitlab", 11, "gl", []Finding{finding("f-gl", "affected")}, now); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveScanFrom(ctx, a, "gitlab", 11, "gl2", nil, now); err != nil {
		t.Fatal(err)
	}
	q, _ := d.Queue(ctx, a)
	if len(q) != 1 || q[0].FID != "f-gh" {
		t.Fatalf("a GitLab rescan resolved GitHub findings: %+v", q)
	}
	if p, _ := d.GitLabProjectByID(ctx, a, 11); p.LastScannedSHA != "gl2" {
		t.Fatalf("last scanned %q", p.LastScannedSHA)
	}
	if err := d.SaveScanFrom(ctx, a, "aws", 11, "x", nil, now); err == nil {
		t.Fatal("an unknown source was accepted")
	}

	if first, err := d.FirstGitLabDelivery(ctx, "wh:1"); err != nil || !first {
		t.Fatal(first, err)
	}
	if first, _ := d.FirstGitLabDelivery(ctx, "wh:1"); first {
		t.Fatal("a delivery was processed twice")
	}

	if err := d.RemoveGitLabConnection(ctx, a, id, "github:alice", now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GitLabConnectionTenant(ctx, id); err != ErrNotFound {
		t.Fatal("a removed connection still takes webhooks")
	}
	if cs, _ := d.GitLabConnections(ctx, a); len(cs) != 0 {
		t.Fatalf("removed connection listed: %+v", cs)
	}
}

// TestReleaseStore: a release and its matrix, with a chain record.
func TestReleaseStore(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	b, _ := d.RegisterInstallation(ctx, 2, "globex", 2)
	id, err := d.AddRelease(ctx, a, Release{Name: "agent v2.1.0", Envelope: json.RawMessage(`{"payloadType":"x"}`), Keys: json.RawMessage(`[]`),
		Subjects: json.RawMessage(`{"agent.tar.gz":"ab"}`), CreatedBy: "github:alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReleaseByID(ctx, b, id); err != ErrNotFound {
		t.Fatal("tenant B read A's release")
	}
	if err := d.SaveReleaseMatrix(ctx, a, id, json.RawMessage(`{"rows":[]}`), "ML-DSA signature present but invalid", time.Now()); err != nil {
		t.Fatal(err)
	}
	r, _ := d.ReleaseByID(ctx, a, id)
	if string(r.Matrix) != `{"rows": []}` || r.Alert == "" {
		t.Fatalf("%+v", r)
	}
	rs, _ := d.Releases(ctx, a)
	if len(rs) != 1 {
		t.Fatal(rs)
	}
	if err := d.SaveReleaseMatrix(ctx, b, id, json.RawMessage(`{}`), "", time.Now()); err == nil {
		t.Fatal("tenant B wrote A's matrix")
	}
}
