package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/pgtest"
)

// TestStage3Schema applies 005 and checks the enrolment crossing point:
// a token redeems once, for its own tenant, and the token table stays
// invisible to the application outside that tenant.
func TestStage3Schema(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	a, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	h := sha256.Sum256([]byte("one-time-token"))
	// The board creates tokens in the tenant's scope, as the application role.
	if err := d.InTenant(ctx, a, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO enrolment_token (tenant_id, token_hash, expires_at) VALUES ($1, $2, now() + interval '1 day')`, a, h[:])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var got, again *string
	if err := pg.App.QueryRow(`SELECT redeem_enrolment($1)::text`, h[:]).Scan(&got); err != nil || got == nil || *got != a {
		t.Fatalf("redeem: %v %v", got, err)
	}
	pg.App.QueryRow(`SELECT redeem_enrolment($1)::text`, h[:]).Scan(&again)
	if again != nil {
		t.Fatal("token redeemed twice")
	}
	var n int
	pg.App.QueryRow(`SELECT count(*) FROM enrolment_token`).Scan(&n)
	if n != 0 {
		t.Fatalf("app saw %d tokens without a tenant", n)
	}
	if _, err := pg.App.Exec(`INSERT INTO job (tenant_id, kind, key) VALUES ($1, 'runner.job', 'r1')`, a); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.App.Exec(`INSERT INTO job (tenant_id, kind, key) VALUES ($1, 'shell.exec', 'r2')`, a); err == nil {
		t.Fatal("unknown job kind accepted")
	}
}
