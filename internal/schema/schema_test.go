package schema_test

import (
	"context"
	"database/sql"
	"encoding/base64"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	_ "github.com/lib/pq"

	"github.com/paymanprime/rotation_pqc/internal/pgtest"
	"github.com/paymanprime/rotation_pqc/internal/schema"
)

func TestMigrationsEmbedded(t *testing.T) {
	ms, err := schema.Migrations()
	want := []string{"001_init", "002_outbox", "003_app", "004_app_ops", "005_stage3", "006_stage4", "007_stage5", "008_stage6"}
	if err != nil || len(ms) != len(want) {
		t.Fatalf("%v %+v", err, ms)
	}
	for i, m := range ms {
		if m.Version != want[i] {
			t.Fatalf("migration %d is %s, want %s", i, m.Version, want[i])
		}
	}
}

// A rerun applies nothing; concurrent runs apply each migration once; an
// edited or unknown migration stops the run.
func TestApply(t *testing.T) {
	db := pgtest.DB(t) // applied once already
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := schema.Apply(ctx, db); err != nil || len(got) != 0 {
				t.Errorf("rerun applied %v: %v", got, err)
			}
		}()
	}
	wg.Wait()
	var n int
	db.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&n)
	if ms, _ := schema.Migrations(); n != len(ms) {
		t.Fatalf("%d migrations recorded", n)
	}
	db.Exec(`UPDATE schema_migrations SET sha256 = 'edited' WHERE version = '001_init'`)
	if _, err := schema.Apply(ctx, db); err == nil || !strings.Contains(err.Error(), "changed after it was applied") {
		t.Fatalf("edited migration: %v", err)
	}
	db.Exec(`UPDATE schema_migrations SET sha256 = $1 WHERE version = '001_init'`, mustSum(t, "001_init"))
	db.Exec(`INSERT INTO schema_migrations (version, sha256) VALUES ('999_future', 'x')`)
	if _, err := schema.Apply(ctx, db); err == nil || !strings.Contains(err.Error(), "does not know") {
		t.Fatalf("unknown migration: %v", err)
	}
}

func mustSum(t *testing.T, v string) string {
	ms, _ := schema.Migrations()
	for _, m := range ms {
		if m.Version == v {
			return m.Sum
		}
	}
	t.Fatal("no migration", v)
	return ""
}

// The verifier is the one PostgreSQL itself computes for the same password
// and salt.
func TestSCRAMVerifierMatchesPostgreSQL(t *testing.T) {
	db := pgtest.DB(t)
	pw := "Zx9-correct-horse-battery"
	if _, err := db.Exec(`SET password_encryption = 'scram-sha-256'`); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.Conn(context.Background())
	defer conn.Close()
	conn.ExecContext(context.Background(), `SET password_encryption = 'scram-sha-256'`)
	conn.ExecContext(context.Background(), `DROP ROLE IF EXISTS scram_probe`)
	if _, err := conn.ExecContext(context.Background(), `CREATE ROLE scram_probe PASSWORD '`+pw+`'`); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(context.Background(), `DROP ROLE scram_probe`)
	var stored string
	if err := conn.QueryRowContext(context.Background(), `SELECT rolpassword FROM pg_authid WHERE rolname = 'scram_probe'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	// SCRAM-SHA-256$4096:salt$StoredKey:ServerKey
	head := strings.SplitN(strings.TrimPrefix(stored, "SCRAM-SHA-256$"), "$", 2)[0]
	iter, _ := strconv.Atoi(strings.Split(head, ":")[0])
	salt, err := base64.StdEncoding.DecodeString(strings.Split(head, ":")[1])
	if err != nil {
		t.Fatal(err)
	}
	got, err := schema.SCRAMVerifier(pw, salt, iter)
	if err != nil || got != stored {
		t.Fatalf("verifier\n got  %s\n want %s (%v)", got, stored, err)
	}
	if _, err := schema.SCRAMVerifier("short", nil, 4096); err == nil {
		t.Fatal("short password accepted")
	}
	if _, err := schema.SCRAMVerifier("has a space in it 1234", nil, 4096); err == nil {
		t.Fatal("password with spaces accepted")
	}
}

// The application role logs in with its password, can do its work, and
// cannot create objects or rewrite the migration history. Resetting the
// password locks out the old one.
func TestAppRole(t *testing.T) {
	db, dsn := pgtest.New(t)
	ctx := context.Background()
	role := "app_" + strings.TrimPrefix(dbName(t, dsn), "t_")
	t.Cleanup(func() {
		db.Exec(`REASSIGN OWNED BY ` + role + ` TO CURRENT_USER`)
		db.Exec(`DROP OWNED BY ` + role)
		db.Exec(`DROP ROLE IF EXISTS ` + role)
	})
	if err := schema.SetAppRole(ctx, db, role, "first-password-0123456789"); err != nil {
		t.Fatal(err)
	}
	if err := schema.SetAppRole(ctx, db, "app; drop table watches", "first-password-0123456789"); err == nil {
		t.Fatal("bad role name accepted")
	}
	app := login(t, dsn, role, "first-password-0123456789")
	mustExec(t, app, `INSERT INTO optout_domains (domain, reason) VALUES ('role.test', 'role test')`)
	var ok bool
	if err := app.QueryRow(`SELECT take_token('role-test', 1, 1, now())`).Scan(&ok); err != nil || !ok {
		t.Fatalf("take_token as app: %v", err)
	}
	mustExec(t, app, `DELETE FROM optout_domains WHERE domain = 'role.test'`)
	var watch int64
	if err := app.QueryRow(`INSERT INTO watches (email, host) VALUES ('a@b.example', 'c.example') RETURNING id`).Scan(&watch); err != nil {
		t.Fatalf("insert with an identity column as app: %v", err)
	}
	for _, bad := range []string{`CREATE TABLE x (i int)`, `DELETE FROM schema_migrations`, `UPDATE schema_migrations SET sha256 = ''`, `DROP TABLE watches`} {
		if _, err := app.Exec(bad); err == nil {
			t.Fatalf("app may run %q", bad)
		}
	}
	if err := schema.SetAppRole(ctx, db, role, "second-password-0123456789"); err != nil {
		t.Fatal(err)
	}
	if err := tryLogin(dsn, role, "first-password-0123456789"); err == nil {
		t.Fatal("old password still works after reset")
	}
	login(t, dsn, role, "second-password-0123456789")
}

func dbName(t *testing.T, dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(u.Path, "/")
}

func withUser(dsn, user, pw string) string {
	u, _ := url.Parse(dsn)
	u.User = url.UserPassword(user, pw)
	return u.String()
}

func tryLogin(dsn, user, pw string) error {
	db, err := sql.Open("postgres", withUser(dsn, user, pw))
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Ping()
}

func login(t *testing.T, dsn, user, pw string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", withUser(dsn, user, pw))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Ping(); err != nil {
		t.Fatalf("login as %s: %v", user, err)
	}
	return db
}

func mustExec(t *testing.T, db *sql.DB, q string) {
	t.Helper()
	if _, err := db.Exec(q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}
