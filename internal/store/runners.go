package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrToken is an enrolment token that is unknown, used or expired.
var ErrToken = errors.New("enrolment token unknown, used or expired")

// NewEnrolmentToken makes a one-time token for a tenant's runner. Only its
// SHA-256 is stored; the token itself is shown once.
func (d *DB) NewEnrolmentToken(ctx context.Context, tenant string, valid time.Duration) (string, time.Time, error) {
	b := make([]byte, 32)
	rand.Read(b)
	tok := "apr_" + hex.EncodeToString(b)
	h := sha256.Sum256([]byte(tok))
	var exp time.Time
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO enrolment_token (tenant_id, token_hash, expires_at)
			VALUES ($1, $2, now() + $3::interval) RETURNING expires_at`, tenant, h[:], fmt.Sprintf("%d seconds", int(valid.Seconds()))).Scan(&exp)
	})
	return tok, exp, err
}

// RedeemEnrolment spends a token (given as its SHA-256) and returns its
// tenant, through the security-definer function of migration 005.
func (d *DB) RedeemEnrolment(ctx context.Context, hash []byte) (string, error) {
	var t sql.NullString
	if err := d.SQL.QueryRowContext(ctx, `SELECT redeem_enrolment($1)::text`, hash).Scan(&t); err != nil {
		return "", err
	}
	if !t.Valid {
		return "", ErrToken
	}
	return t.String, nil
}

// RunnerEnrolled records a runner's current certificate.
func (d *DB) RunnerEnrolled(ctx context.Context, tenant, id, serial string, notAfter time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		// A runner name belongs to one tenant: the primary key is global,
		// and the update below cannot reach another tenant's row.
		res, err := tx.ExecContext(ctx, `INSERT INTO runner (tenant_id, id, cert_serial, not_after) VALUES ($1, $2, $3, $4)
			ON CONFLICT (id) DO UPDATE SET cert_serial = EXCLUDED.cert_serial, not_after = EXCLUDED.not_after
			WHERE runner.tenant_id = EXCLUDED.tenant_id AND runner.revoked_at IS NULL`, tenant, id, serial, notAfter)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("runner %s: not this tenant's, or revoked", id)
		}
		return nil
	})
}

// RunnerCurrent reports whether a runner is enrolled, not revoked and
// presenting its current certificate, and notes that it was seen.
func (d *DB) RunnerCurrent(ctx context.Context, tenant, id, serial string) (bool, error) {
	ok := false
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE runner SET last_seen = now() WHERE id = $1 AND cert_serial = $2 AND revoked_at IS NULL`, id, serial)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// RunnerHello records what a runner reports about itself.
func (d *DB) RunnerHello(ctx context.Context, tenant, id, version string, allow json.RawMessage) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE runner SET version = $2, allow_list = $3 WHERE id = $1`, id, version, string(allow))
		return err
	})
}

// Runner is an enrolled runner, as the board shows it.
type Runner struct {
	ID         string          `json:"id"`
	Version    string          `json:"version,omitempty"`
	Allow      json.RawMessage `json:"allow"`
	EnrolledAt time.Time       `json:"enrolled_at"`
	LastSeen   *time.Time      `json:"last_seen,omitempty"`
	NotAfter   *time.Time      `json:"not_after,omitempty"`
	RevokedAt  *time.Time      `json:"revoked_at,omitempty"`
}

// Runners lists a tenant's runners, newest first.
func (d *DB) Runners(ctx context.Context, tenant string) ([]Runner, error) {
	var out []Runner
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(version, ''), allow_list, enrolled_at, last_seen, not_after, revoked_at
			FROM runner ORDER BY enrolled_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Runner
			var allow []byte
			if err := rows.Scan(&r.ID, &r.Version, &allow, &r.EnrolledAt, &r.LastSeen, &r.NotAfter, &r.RevokedAt); err != nil {
				return err
			}
			r.Allow = allow
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeRunner stops a runner at its next request.
func (d *DB) RevokeRunner(ctx context.Context, tenant, id string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE runner SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, id, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// EnqueueRunnerJob queues a job for a tenant's runners (for one runner if
// runner is not empty) and returns its ID. The payload is the runner's
// job without its ID, which the endpoint fills in from the row.
func (d *DB) EnqueueRunnerJob(ctx context.Context, tenant, runner, key string, payload any) (int64, error) {
	b, _ := json.Marshal(payload)
	var id int64
	err := d.SQL.QueryRowContext(ctx, `INSERT INTO job (tenant_id, kind, key, payload, runner_id) VALUES ($1, 'runner.job', $2, $3, NULLIF($4, ''))
		ON CONFLICT (kind, key) DO UPDATE SET key = EXCLUDED.key RETURNING id`, tenant, key, string(b), runner).Scan(&id)
	return id, err
}

// ClaimRunnerJob gives the next job of the tenant that this runner may
// take, leased for lease; a runner that dies loses the lease and the job
// goes to the next poll. A job three runners failed to finish is closed
// with an error result.
func (d *DB) ClaimRunnerJob(ctx context.Context, tenant, runner string, lease time.Duration) (int64, json.RawMessage, error) {
	if _, err := d.SQL.ExecContext(ctx, `UPDATE job SET done_at = now(), result = '{"error":"no runner finished it"}', locked_until = NULL
		WHERE kind = 'runner.job' AND tenant_id = $1 AND done_at IS NULL AND attempts >= 3 AND locked_until < now()`, tenant); err != nil {
		return 0, nil, err
	}
	var id int64
	var p []byte
	err := d.SQL.QueryRowContext(ctx, `UPDATE job SET locked_until = now() + $3::interval, attempts = attempts + 1
		WHERE id = (SELECT id FROM job WHERE kind = 'runner.job' AND tenant_id = $1 AND done_at IS NULL AND run_after <= now()
		            AND (locked_until IS NULL OR locked_until < now()) AND (runner_id IS NULL OR runner_id = $2) AND attempts < 3
		            ORDER BY run_after, id LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING id, payload`, tenant, runner, fmt.Sprintf("%d seconds", int(lease.Seconds()))).Scan(&id, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return id, p, err
}

// CompleteRunnerJob stores a result; false if the job is not this
// tenant's open runner job, or belongs to another runner.
func (d *DB) CompleteRunnerJob(ctx context.Context, tenant, runner string, id int64, result json.RawMessage) (bool, error) {
	res, err := d.SQL.ExecContext(ctx, `UPDATE job SET done_at = now(), result = $4, locked_until = NULL, last_error = NULL
		WHERE id = $3 AND tenant_id = $1 AND kind = 'runner.job' AND done_at IS NULL AND (runner_id IS NULL OR runner_id = $2)`,
		tenant, runner, id, string(result))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// RunnerJobResult returns a runner job's result once it is done; done is
// false while it waits or runs.
func (d *DB) RunnerJobResult(ctx context.Context, tenant string, id int64) (result json.RawMessage, done bool, err error) {
	var r []byte
	var at sql.NullTime
	err = d.SQL.QueryRowContext(ctx, `SELECT result, done_at FROM job WHERE id = $1 AND tenant_id = $2 AND kind = 'runner.job'`, id, tenant).Scan(&r, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrNotFound
	}
	return r, at.Valid, err
}

// RunnerCA returns the stored runner CA certificate, or nil.
func (d *DB) RunnerCA(ctx context.Context) (keyID string, der []byte, err error) {
	err = d.SQL.QueryRowContext(ctx, `SELECT key_id, cert FROM runner_ca WHERE id = 1`).Scan(&keyID, &der)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	return keyID, der, err
}

// SetRunnerCA stores the CA certificate unless one is stored already, and
// returns the one that is stored (two tasks starting at once agree).
func (d *DB) SetRunnerCA(ctx context.Context, keyID string, der []byte) (string, []byte, error) {
	if _, err := d.SQL.ExecContext(ctx, `INSERT INTO runner_ca (id, key_id, cert) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING`, keyID, der); err != nil {
		return "", nil, err
	}
	return d.RunnerCA(ctx)
}
