package store

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/pgtest"
)

func finding(fid, status string) Finding {
	return Finding{FID: fid, Surface: "cert", Rule: "cert.chain.p256-ca", Client: "certbot", Status: status,
		Location: json.RawMessage(`{"file":"renewal/x.conf","line":3}`), Current: "ec256", Target: "rsa3072"}
}

// TestTwoTenantIsolation is the M4 exit check: neither tenant can read or
// write the other's rows through the store or through raw SQL as the app.
func TestTwoTenantIsolation(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, err := d.RegisterInstallation(ctx, 1001, "acme", 11)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := d.RegisterInstallation(ctx, 1002, "globex", 12)
	if again, _ := d.RegisterInstallation(ctx, 1001, "acme", 11); again != a || a == b {
		t.Fatal("registration not idempotent or tenants collide")
	}
	d.UpsertRepos(ctx, a, []Repo{{1, 1001, "acme/infra", "main"}})
	d.UpsertRepos(ctx, b, []Repo{{2, 1002, "globex/web", "main"}})
	now := time.Now()
	if err := d.SaveScan(ctx, a, 1, "sha-a", []Finding{finding("fa1", "affected"), finding("fa2", "change")}, now); err != nil {
		t.Fatal(err)
	}
	d.SaveScan(ctx, b, 2, "sha-b", []Finding{finding("fb1", "affected")}, now)

	qa, _ := d.Queue(ctx, a)
	qb, _ := d.Queue(ctx, b)
	if len(qa) != 2 || len(qb) != 1 || qb[0].FID != "fb1" {
		t.Fatalf("queues: %d %d", len(qa), len(qb))
	}
	if _, err := d.FindingByID(ctx, a, qb[0].ID); err != ErrNotFound {
		t.Fatalf("tenant A read B's finding: %v", err)
	}

	// Raw SQL as the app role, with tenant A set.
	tx, _ := pg.App.BeginTx(ctx, nil)
	tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, a)
	var n int
	tx.QueryRow(`SELECT count(*) FROM finding`).Scan(&n)
	if n != 2 {
		t.Fatalf("select without a filter saw %d rows", n)
	}
	res, _ := tx.Exec(`UPDATE finding SET status = 'compliant' WHERE fid = 'fb1'`)
	if k, _ := res.RowsAffected(); k != 0 {
		t.Fatal("tenant A updated B's row")
	}
	_, err = tx.Exec(`INSERT INTO finding (tenant_id, source, fid, surface, rule, client, location, current, status) VALUES ($1, 'repo', 'x', 'cert', 'r', 'c', '{}', 'c', 'affected')`, b)
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("insert into B's tenant allowed: %v", err)
	}
	tx.Rollback()

	// No tenant set: nothing is visible and nothing can be written.
	// Both states of an unset tenant: a fresh connection (NULL) and one a
	// previous transaction used (empty string).
	pg.App.SetMaxOpenConns(1)
	for _, q := range []string{`SELECT count(*) FROM finding`, `SELECT count(*) FROM installation`, `SELECT count(*) FROM tenant`, `SELECT count(*) FROM repository`} {
		n = -1
		if err := pg.App.QueryRow(q).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s without a tenant: %d rows, %v", q, n, err)
		}
	}
	pg.App.SetMaxOpenConns(0)
	// The app cannot change the schema or turn the policies off.
	for _, q := range []string{`ALTER TABLE finding DISABLE ROW LEVEL SECURITY`, `DROP POLICY tenant_isolation ON finding`, `CREATE TABLE x (i int)`, `TRUNCATE finding`} {
		if _, err := pg.App.Exec(q); err == nil {
			t.Errorf("app ran %q", q)
		}
	}

	// Sign-in: a user sees the tenants of the installations GitHub lists.
	ts, err := d.TenantsForUser(ctx, 501, "alice", []int64{1001})
	if err != nil || len(ts) != 1 || ts[0].ID != a {
		t.Fatalf("alice: %+v %v", ts, err)
	}
	ts, _ = d.TenantsForUser(ctx, 502, "mallory", []int64{9999})
	if len(ts) != 0 {
		t.Fatalf("mallory: %+v", ts)
	}
	if got, _ := d.InstallationTenant(ctx, 1002); got != b {
		t.Fatal("installation lookup")
	}

	// Every table with a tenant_id column has row-level security with a
	// policy, and every one but the nine the crossing points read or write forces
	// it on its owner too; jobs are the one exception, by design.
	rows, err := pg.Owner.Query(`SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		(SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind = 'r'
		  AND (EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id') OR c.relname = 'tenant')`)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for rows.Next() {
		var name string
		var rls, force bool
		var policies int
		rows.Scan(&name, &rls, &force, &policies)
		checked++
		switch name {
		case "job":
			continue
		case "tenant", "installation", "membership", "enrolment_token", "gitlab_connection", "sso_connection", "sso_pending", "scim_token", "api_token":
			if !rls || policies == 0 {
				t.Errorf("%s: row-level security %v, %d policies", name, rls, policies)
			}
		default:
			if !rls || !force || policies == 0 {
				t.Errorf("%s: row-level security %v, forced %v, %d policies", name, rls, force, policies)
			}
		}
	}
	rows.Close()
	if checked < 10 {
		t.Fatalf("only %d tenant tables found", checked)
	}

	// A second scan without fa2 resolves it.
	d.SaveScan(ctx, a, 1, "sha-a2", []Finding{finding("fa1", "affected")}, now.Add(time.Hour))
	if qa, _ = d.Queue(ctx, a); len(qa) != 1 {
		t.Fatalf("resolution: %d open", len(qa))
	}
}

func TestJobs(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	if ok, _ := d.Enqueue(ctx, a, "scan.repo", "1/abc", map[string]any{"repo": 1}); !ok {
		t.Fatal("enqueue")
	}
	if ok, _ := d.Enqueue(ctx, a, "scan.repo", "1/abc", nil); ok {
		t.Fatal("duplicate job accepted")
	}
	for i := 0; i < 39; i++ {
		d.Enqueue(ctx, a, "scan.repo", "k"+string(rune('a'+i%26))+string(rune('a'+i/26)), nil)
	}
	var mu sync.Mutex
	got := map[int64]int{}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				j, err := d.Claim(ctx, []string{"scan.repo"}, time.Minute)
				if err != nil || j == nil {
					return
				}
				mu.Lock()
				got[j.ID]++
				mu.Unlock()
				d.Done(ctx, j.ID)
			}
		}()
	}
	wg.Wait()
	if len(got) != 40 {
		t.Fatalf("%d jobs claimed", len(got))
	}
	for id, n := range got {
		if n != 1 {
			t.Fatalf("job %d claimed %d times", id, n)
		}
	}
	// An expired lease makes the job claimable again; a failure backs off.
	d.Enqueue(ctx, a, "pr.open", "c1", nil)
	j, _ := d.Claim(ctx, []string{"pr.open"}, time.Second)
	if j2, _ := d.Claim(ctx, []string{"pr.open"}, time.Second); j2 != nil {
		t.Fatal("leased job claimed twice")
	}
	time.Sleep(1200 * time.Millisecond)
	j3, _ := d.Claim(ctx, []string{"pr.open"}, time.Minute)
	if j3 == nil || j3.ID != j.ID || j3.Attempts != 2 {
		t.Fatalf("lease expiry: %+v", j3)
	}
	d.Retry(ctx, j3, context.DeadlineExceeded)
	if j4, _ := d.Claim(ctx, []string{"pr.open"}, time.Minute); j4 != nil {
		t.Fatal("retried job ran before its backoff")
	}
	if first, _ := d.FirstDelivery(ctx, "d-1", "push"); !first {
		t.Fatal("delivery")
	}
	if first, _ := d.FirstDelivery(ctx, "d-1", "push"); first {
		t.Fatal("redelivery not detected")
	}
}
