// Package pgtest gives tests a fresh PostgreSQL database with the
// migrations applied. It needs PGTEST_URL, a connection string for a
// superuser of a scratch server (scripts/pgtest.sh starts one and prints
// it); without it, tests that need a database are skipped, unless
// PGTEST_REQUIRED=1 (set in CI), when they fail.
package pgtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	_ "github.com/lib/pq"

	"github.com/paymanprime/rotation_pqc/internal/schema"
)

func admin(t testing.TB) string {
	t.Helper()
	a := os.Getenv("PGTEST_URL")
	if a == "" {
		if os.Getenv("PGTEST_REQUIRED") == "1" {
			t.Fatal("PGTEST_URL is not set; start a server with scripts/pgtest.sh")
		}
		t.Skip("PGTEST_URL is not set; start a server with scripts/pgtest.sh to run database tests")
	}
	return a
}

func suffix() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func dsn(base, user, password, db string) string {
	u, _ := url.Parse(base)
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	u.Path = "/" + db
	return u.String()
}

func open(t testing.TB, d string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", d)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// New creates a database, applies the migrations as the superuser, and
// returns a superuser connection to it with its connection string. The
// database is dropped when the test ends.
func New(t testing.TB) (*sql.DB, string) {
	t.Helper()
	a := admin(t)
	root := open(t, a)
	name := "t_" + suffix()
	if _, err := root.Exec(`CREATE DATABASE ` + name); err != nil {
		t.Fatal(err)
	}
	d := dsn(a, "", "", name)
	db := open(t, d)
	t.Cleanup(func() {
		db.Close()
		root.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
		root.Close()
	})
	if _, err := schema.Apply(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db, d
}

// DB is New without the connection string.
func DB(t testing.TB) *sql.DB {
	db, _ := New(t)
	return db
}

// Roles is a database set up as in production: Owner is the role that
// owns the schema and ran the migrations, and is not a superuser (like
// the RDS master user, it does not bypass row-level security); App is the
// role the services log in as, set up by the production migration code.
type Roles struct {
	Owner, App       *sql.DB
	OwnerDSN, AppDSN string
	AppRole          string
}

// Start creates the owner and application roles and a database owned by
// the owner, applies the migrations as the owner, and sets up the
// application role. Everything is dropped when the test ends.
func Start(t testing.TB) Roles {
	t.Helper()
	a := admin(t)
	root := open(t, a)
	s := suffix()
	name, owner, app := "t_"+s, "owner_"+s, "app_"+s
	ownerPW, appPW := "owner-pw-"+suffix(), "app-pw-"+suffix()+suffix()
	for _, q := range []string{
		`CREATE ROLE ` + owner + ` LOGIN NOSUPERUSER NOBYPASSRLS CREATEROLE PASSWORD '` + ownerPW + `'`,
		`CREATE DATABASE ` + name + ` OWNER ` + owner,
	} {
		if _, err := root.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	r := Roles{OwnerDSN: dsn(a, owner, ownerPW, name), AppDSN: dsn(a, app, appPW, name), AppRole: app}
	r.Owner = open(t, r.OwnerDSN)
	t.Cleanup(func() {
		r.Owner.Close()
		if r.App != nil {
			r.App.Close()
		}
		root.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
		root.Exec(`DROP ROLE IF EXISTS ` + app)
		root.Exec(`DROP ROLE IF EXISTS ` + owner)
		root.Close()
	})
	// The public schema belongs to pg_database_owner, that is, to the owner.
	if _, err := schema.Apply(context.Background(), r.Owner); err != nil {
		t.Fatal(err)
	}
	if err := schema.SetAppRole(context.Background(), r.Owner, app, appPW); err != nil {
		t.Fatal(err)
	}
	r.App = open(t, r.AppDSN)
	return r
}
