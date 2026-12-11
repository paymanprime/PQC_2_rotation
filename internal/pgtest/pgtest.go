// Package pgtest gives tests a fresh PostgreSQL database with the
// migrations applied. It needs PGTEST_URL, a connection string for a role
// that may create databases (scripts/pgtest.sh starts a scratch server and
// prints one); without it, tests that need a database are skipped, unless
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

// New creates a database, applies the migrations, and returns it with its
// connection string. The database is dropped when the test ends.
func New(t testing.TB) (*sql.DB, string) {
	t.Helper()
	admin := os.Getenv("PGTEST_URL")
	if admin == "" {
		if os.Getenv("PGTEST_REQUIRED") == "1" {
			t.Fatal("PGTEST_URL is not set; start a server with scripts/pgtest.sh")
		}
		t.Skip("PGTEST_URL is not set; start a server with scripts/pgtest.sh to run database tests")
	}
	root, err := sql.Open("postgres", admin)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	name := "t_" + hex.EncodeToString(b)
	if _, err := root.Exec(`CREATE DATABASE ` + name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	dsn := u.String()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		root.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
		root.Close()
	})
	if _, err := schema.Apply(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db, dsn
}

// DB is New without the connection string.
func DB(t testing.TB) *sql.DB {
	db, _ := New(t)
	return db
}
