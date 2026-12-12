package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/auditlog"
)

// ChangeClosed marks the change on a branch closed when its pull request is
// closed without merging. The finding stays on the queue.
func (d *DB) ChangeClosed(ctx context.Context, tenant, branch string) (string, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `UPDATE change SET status = 'closed', updated_at = now()
			WHERE branch = $1 AND pr_number IS NOT NULL AND status NOT IN ('merged', 'closed') RETURNING id`, branch).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, tenant, time.Now(), auditlog.Event{Actor: Actor("system"), Action: "change.closed", Target: branch,
			Details: map[string]any{"change": id, "outcome": "closed without merging"}})
		return err
	})
	return id, err
}

// SetSuspended records that an installation was suspended or unsuspended.
// Suspended installations are hidden from sign-in and their jobs are
// skipped; GitHub refuses their tokens anyway.
func (d *DB) SetSuspended(ctx context.Context, tenant string, installation int64, suspended bool, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var at any
		if suspended {
			at = now
		}
		_, err := tx.ExecContext(ctx, `UPDATE installation SET suspended_at = $2 WHERE id = $1`, installation, at)
		return err
	})
}

// InstallationUsable reports whether an installation exists, is not
// deleted and is not suspended.
func (d *DB) InstallationUsable(ctx context.Context, tenant string, installation int64) (bool, error) {
	var ok bool
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM installation WHERE id = $1 AND deleted_at IS NULL AND suspended_at IS NULL)`,
			installation).Scan(&ok)
	})
	return ok, err
}

// MarkDeleted records that the App was uninstalled. The tenant's data is
// purged 30 days later unless the App is installed again.
func (d *DB) MarkDeleted(ctx context.Context, tenant string, installation int64, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE installation SET deleted_at = $2 WHERE id = $1`, installation, now)
		return err
	})
}

// PurgeTenant deletes everything a tenant has, if every one of its
// installations is still deleted. It reports whether it purged.
func (d *DB) PurgeTenant(ctx context.Context, tenant string) (bool, error) {
	purged := false
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var live int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM installation WHERE deleted_at IS NULL`).Scan(&live); err != nil {
			return err
		}
		if live > 0 {
			return nil // installed again: keep everything
		}
		// The evidence chain goes through its crossing point: the services
		// may not delete records, and the function checks that every
		// installation of the tenant is deleted.
		if _, err := tx.ExecContext(ctx, `SELECT purge_evidence($1)`, tenant); err != nil {
			return err
		}
		for _, q := range []string{
			// Stage 6: SCIM, API tokens, audit export settings, customer keys
			// (the audit log itself goes with the evidence, above).
			`DELETE FROM scim_group`, `DELETE FROM scim_user`, `DELETE FROM scim_token`, `DELETE FROM scim_config`,
			`DELETE FROM api_token`, `DELETE FROM audit_recipient`, `DELETE FROM cmk_key`,
			// Stage 5: single sign-on, GitLab, re-signing.
			`DELETE FROM sso_pending`, `DELETE FROM sso_identity`, `DELETE FROM sso_connection`,
			`DELETE FROM gitlab_project`, `DELETE FROM gitlab_connection`, `DELETE FROM resign_release`,
			// Stage 4: graphs name repositories.
			`DELETE FROM pki_graph`, `DELETE FROM pki_plan`, `DELETE FROM pki_readiness`, `DELETE FROM planner_setting`, `DELETE FROM planner_call`,
			// Stage 3 next: canaries name changes, rotations and deploy
			// keys name repositories.
			`DELETE FROM canary_decision`, `DELETE FROM canary_window`, `DELETE FROM canary`,
			`DELETE FROM rotation_client`, `DELETE FROM rotation`, `DELETE FROM deploy_key`,
			`DELETE FROM runner`, `DELETE FROM enrolment_token`,
			`DELETE FROM evidence`, `DELETE FROM change`, `DELETE FROM finding`, `DELETE FROM repo_fact`,
			`DELETE FROM repository`, `DELETE FROM aws_connection`, `DELETE FROM membership`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		// Jobs are not tenant data (no row-level security), but they name
		// the tenant; the tenant row can go only after them.
		if _, err := tx.ExecContext(ctx, `DELETE FROM job WHERE tenant_id = $1`, tenant); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM installation`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tenant WHERE id = $1`, tenant); err != nil {
			return err
		}
		purged = true
		return nil
	})
	return purged, err
}

// RemoveRepos records repositories taken out of the installation; their
// open findings are resolved, since we can no longer see them.
func (d *DB) RemoveRepos(ctx context.Context, tenant string, ids []int64, now time.Time) error {
	b, _ := json.Marshal(ids)
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE repository SET removed_at = $2
			WHERE id = ANY (ARRAY(SELECT jsonb_array_elements_text($1::jsonb)::bigint))`, string(b), now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE finding SET resolved_at = $2 WHERE resolved_at IS NULL AND source = 'repo'
			AND repo_id = ANY (ARRAY(SELECT jsonb_array_elements_text($1::jsonb)::bigint))`, string(b), now)
		return err
	})
}

// RepoByID returns a repository of the tenant.
func (d *DB) RepoByID(ctx context.Context, tenant string, id int64) (Repo, bool, error) {
	var r Repo
	var removed sql.NullTime
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT id, installation_id, full_name, default_branch, removed_at FROM repository WHERE id = $1`, id).
			Scan(&r.ID, &r.Installation, &r.FullName, &r.DefaultBranch, &removed)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, ErrNotFound
	}
	return r, !removed.Valid, err
}

// SetDefaultBranch records the branch GitHub reports as the default.
func (d *DB) SetDefaultBranch(ctx context.Context, tenant string, repo int64, branch string) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE repository SET default_branch = $2 WHERE id = $1`, repo, branch)
		return err
	})
}

// Facts are the answers people gave for a repository: key -> value.
func (d *DB) Facts(ctx context.Context, tenant string, repo int64) (map[string]string, error) {
	out := map[string]string{}
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT key, value FROM repo_fact WHERE repo_id = $1`, repo)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k, v string
			if err := rows.Scan(&k, &v); err != nil {
				return err
			}
			out[k] = v
		}
		return rows.Err()
	})
	return out, err
}

// SetFact records an answer.
func (d *DB) SetFact(ctx context.Context, tenant string, repo int64, key, value, by string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO repo_fact (tenant_id, repo_id, key, value, set_by, set_at) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (tenant_id, repo_id, key) DO UPDATE SET value = EXCLUDED.value, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`,
			tenant, repo, key, value, by, now)
		return err
	})
}

// Evidence is the record of a merged change and how it was closed.
type Evidence struct {
	ChangeID  string          `json:"change_id"`
	Record    json.RawMessage `json:"record"`
	Digest    string          `json:"digest"`
	ProbeHost string          `json:"probe_host,omitempty"`
	Probes    int             `json:"probes"`
	Outcome   string          `json:"outcome,omitempty"`
	ClosedAt  *time.Time      `json:"closed_at,omitempty"`
}

// SaveEvidence writes or replaces the record for a change. When the
// record is closed, its bundle also becomes a change.closed record in the
// tenant's evidence chain, in the same transaction.
func (d *DB) SaveEvidence(ctx context.Context, tenant string, e Evidence) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if e.ClosedAt != nil {
			// The first record lists the bundles as they were before this one closed.
			if err := ensureGenesis(ctx, tx, tenant, *e.ClosedAt); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO evidence (tenant_id, change_id, record, digest, probe_host, probes, outcome, closed_at)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, NULLIF($7, ''), $8)
			ON CONFLICT (tenant_id, change_id) DO UPDATE SET record = EXCLUDED.record, digest = EXCLUDED.digest, probe_host = EXCLUDED.probe_host,
			  probes = EXCLUDED.probes, outcome = EXCLUDED.outcome, closed_at = EXCLUDED.closed_at`,
			tenant, e.ChangeID, string(e.Record), e.Digest, e.ProbeHost, e.Probes, e.Outcome, e.ClosedAt)
		if err != nil || e.ClosedAt == nil {
			return err
		}
		_, err = appendEvidence(ctx, tx, tenant, "change.closed", "change/"+e.ChangeID, *e.ClosedAt, ChangeClosedBody(e))
		return err
	})
}

// ChangeClosedBody is the chain record of a closed change: the Stage 1
// bundle itself, with its digest.
func ChangeClosedBody(e Evidence) map[string]any {
	return map[string]any{"change": e.ChangeID, "digest": e.Digest, "outcome": e.Outcome, "probes": e.Probes, "bundle": e.Record}
}

// EvidenceFor returns the record of a change.
func (d *DB) EvidenceFor(ctx context.Context, tenant, change string) (Evidence, error) {
	var e Evidence
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var host, outcome sql.NullString
		var closed sql.NullTime
		var rec []byte
		err := tx.QueryRowContext(ctx, `SELECT change_id, record, digest, probe_host, probes, outcome, closed_at FROM evidence WHERE change_id = $1`, change).
			Scan(&e.ChangeID, &rec, &e.Digest, &host, &e.Probes, &outcome, &closed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		e.Record, e.ProbeHost, e.Outcome = rec, host.String, outcome.String
		if closed.Valid {
			e.ClosedAt = &closed.Time
		}
		return err
	})
	return e, err
}

// AWSConnections lists a tenant's connections that have not been removed.
func (d *DB) AWSConnections(ctx context.Context, tenant string) ([]AWSConnection, error) {
	var out []AWSConnection
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, role_arn, external_id, last_scan, array_to_json(regions) FROM aws_connection
			WHERE removed_at IS NULL ORDER BY role_arn`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c AWSConnection
			var regions []byte
			if err := rows.Scan(&c.ID, &c.RoleARN, &c.ExternalID, &c.LastScan, &regions); err != nil {
				return err
			}
			json.Unmarshal(regions, &c.Regions)
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// RemoveAWSConnection stops scanning an account and resolves its findings.
func (d *DB) RemoveAWSConnection(ctx context.Context, tenant, id string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE aws_connection SET removed_at = $2 WHERE id = $1 AND removed_at IS NULL`, id, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `UPDATE finding SET resolved_at = $2 WHERE source = 'aws' AND location->>'connection' = $1 AND resolved_at IS NULL`, id, now)
		return err
	})
}

// ChangeSummary is what the queue shows of a finding's change.
type ChangeSummary struct {
	ID     string
	Status string
	PR     int
}

// ChangeSummaries maps finding IDs to their latest change.
func (d *DB) ChangeSummaries(ctx context.Context, tenant string) (map[string]ChangeSummary, error) {
	out := map[string]ChangeSummary{}
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (finding_id) finding_id, id, status, COALESCE(pr_number, 0)
			FROM change ORDER BY finding_id, updated_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f string
			var c ChangeSummary
			if err := rows.Scan(&f, &c.ID, &c.Status, &c.PR); err != nil {
				return err
			}
			out[f] = c
		}
		return rows.Err()
	})
	return out, err
}
