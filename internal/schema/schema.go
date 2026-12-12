// Package schema holds the database migrations and applies them. Each
// migration runs in one transaction and is recorded with its checksum, so
// a rerun is a no-op and an applied migration that was later edited is
// refused. Migrations only add things in Stage 1; one that removes anything
// ships in a later release than the code that stops using it (expand, then
// contract), so the code running during a deploy works with either schema.
package schema

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

//go:embed migrations/*.sql
var files embed.FS

type Migration struct {
	Version string // file name without .sql: 001_init
	SQL     string
	Sum     string // SHA-256 of the file
}

var versionRe = regexp.MustCompile(`^[0-9]{3}_[a-z0-9_]+$`)

// Migrations returns the embedded migrations in order.
func Migrations() ([]Migration, error) {
	names, err := fs.Glob(files, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []Migration
	for _, n := range names {
		v := strings.TrimSuffix(strings.TrimPrefix(n, "migrations/"), ".sql")
		if !versionRe.MatchString(v) {
			return nil, fmt.Errorf("migration file %s: want NNN_name.sql", n)
		}
		b, err := files.ReadFile(n)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(b)
		out = append(out, Migration{Version: v, SQL: string(b), Sum: hex.EncodeToString(h[:])})
	}
	return out, nil
}

// lockID is the advisory lock that keeps two migration runs apart.
const lockID = 0x726f746174696f6e // "rotation"

// Apply applies the pending migrations in order and returns the versions it
// applied. It holds an advisory lock for the whole run.
func Apply(ctx context.Context, db *sql.DB) ([]string, error) {
	ms, err := Migrations()
	if err != nil {
		return nil, err
	}
	conn, err := db.Conn(ctx) // the advisory lock belongs to one session
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lockID); err != nil {
		return nil, err
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, lockID)
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
  version    text PRIMARY KEY,
  sha256     text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now()
)`); err != nil {
		return nil, err
	}
	have := map[string]string{}
	rows, err := conn.QueryContext(ctx, `SELECT version, sha256 FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v, s string
		if err := rows.Scan(&v, &s); err != nil {
			rows.Close()
			return nil, err
		}
		have[v] = s
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, m := range ms {
		known[m.Version] = true
	}
	for v := range have {
		if !known[v] {
			return nil, fmt.Errorf("the database has migration %s, which this build does not know: is an older build running the migration?", v)
		}
	}
	var applied []string
	for _, m := range ms {
		if sum, ok := have[m.Version]; ok {
			if sum != m.Sum {
				return applied, fmt.Errorf("migration %s was changed after it was applied; add a new migration instead", m.Version)
			}
			continue
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return applied, err
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			tx.Rollback()
			return applied, fmt.Errorf("migration %s: %w", m.Version, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, sha256) VALUES ($1, $2)`, m.Version, m.Sum); err != nil {
			tx.Rollback()
			return applied, err
		}
		if err := tx.Commit(); err != nil {
			return applied, err
		}
		applied = append(applied, m.Version)
	}
	return applied, nil
}

// AppendOnly are the tables the services may insert into but never
// update or delete from.
var AppendOnly = []string{"evidence_record", "evidence_head", "evidence_key", "evidence_export", "audit_event", "audit_export"}

var roleRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// SetAppRole creates the login role the services use, or resets its
// password, and grants it exactly what they need: read and write the
// tables, take tokens, but not create objects or rewrite the migration
// history. The password reaches the server only as a SCRAM-SHA-256
// verifier, so it never appears in the statement text, which the server
// may log.
func SetAppRole(ctx context.Context, db *sql.DB, role, password string) error {
	if !roleRe.MatchString(role) {
		return fmt.Errorf("role name %q: want lower-case letters, digits and underscores", role)
	}
	verifier, err := SCRAMVerifier(password, nil, 4096)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).Scan(&exists); err != nil {
		return err
	}
	stmts := []string{}
	if !exists {
		stmts = append(stmts, `CREATE ROLE `+role+` LOGIN`)
	}
	stmts = append(stmts,
		// Utility statements take no parameters; the verifier is base64 and
		// separators only, and is quoted anyway.
		`ALTER ROLE `+role+` LOGIN PASSWORD `+quoteLiteral(verifier),
		`REVOKE CREATE ON SCHEMA public FROM PUBLIC`,
		`GRANT USAGE ON SCHEMA public TO `+role,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO `+role,
		// Taken back explicitly, so that a broader grant made by hand during
		// an incident is undone by the next migration run.
		`REVOKE TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public FROM `+role,
		`REVOKE INSERT, UPDATE, DELETE ON schema_migrations FROM `+role,
		`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO `+role,
		`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO `+role,
	)
	// The deployment's region (Stage 5) is set by this task, never by the
	// services.
	stmts = append(stmts, `DO $$ BEGIN IF to_regclass('public.deployment') IS NOT NULL THEN
		EXECUTE 'REVOKE INSERT, UPDATE, DELETE ON deployment FROM `+role+`'; END IF; END $$`)
	// The evidence chain is append-only for the services (Stage 4): they
	// may add records, heads and keys, never change or remove them. The
	// tables exist only once 006 has run, so each revoke is conditional.
	for _, t := range AppendOnly {
		stmts = append(stmts, `DO $$ BEGIN IF to_regclass('public.`+t+`') IS NOT NULL THEN
			EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON `+t+` FROM `+role+`'; END IF; END $$`)
	}
	for _, s := range stmts {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			// The statement holding the verifier is not repeated in the error.
			return fmt.Errorf("setting up role %s: %w", role, err)
		}
	}
	// A role created here has none of these; one created by hand might.
	// Only a superuser may take some of them away, so say so and stop.
	var super, createdb, createrole, bypass bool
	if err := tx.QueryRowContext(ctx, `SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = $1`, role).
		Scan(&super, &createdb, &createrole, &bypass); err != nil {
		return err
	}
	if super || createdb || createrole || bypass {
		return fmt.Errorf("role %s may create databases or roles or bypass row-level security; the services must not: remove those attributes by hand", role)
	}
	return tx.Commit()
}

func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// SCRAMVerifier computes the SCRAM-SHA-256 verifier PostgreSQL stores for a
// password (RFC 5802 and RFC 7677): SCRAM-SHA-256$iter:salt$StoredKey:ServerKey.
// The password must be printable ASCII, for which SASLprep changes nothing.
// A nil salt means a fresh random one.
func SCRAMVerifier(password string, salt []byte, iter int) (string, error) {
	if len(password) < 16 {
		return "", errors.New("the application password must be at least 16 characters")
	}
	for _, c := range []byte(password) {
		if c < 0x21 || c > 0x7e {
			return "", errors.New("the application password must be printable ASCII without spaces")
		}
	}
	if salt == nil {
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, s string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(s))
		return m.Sum(nil)
	}
	stored := sha256.Sum256(mac(salted, "Client Key"))
	server := mac(salted, "Server Key")
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, b64(salt), b64(stored[:]), b64(server)), nil
}

// CellRe is a deployment cell's name (Stage 6): a region's shared cell
// (us, eu) or a dedicated one (ded-<name>), as migration 008 checks it.
var CellRe = regexp.MustCompile(`^(us|eu|ded-[a-z0-9][a-z0-9-]{1,23})$`)

// SetRegion records which region this database serves (Stage 5). It is
// set once: a database that serves one region refuses another, so a
// misconfigured task cannot relabel a deployment's tenants.
func SetRegion(ctx context.Context, db *sql.DB, region string) error {
	if !CellRe.MatchString(region) {
		return fmt.Errorf("region %q: want us, eu or a dedicated cell ded-<name>", region)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO deployment (region) VALUES ($1) ON CONFLICT (only_row) DO NOTHING`, region); err != nil {
		return err
	}
	var have string
	if err := db.QueryRowContext(ctx, `SELECT region FROM deployment`).Scan(&have); err != nil {
		return err
	}
	if have != region {
		return fmt.Errorf("this database serves region %s, not %s", have, region)
	}
	return nil
}
