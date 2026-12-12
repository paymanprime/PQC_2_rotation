// Package store is the platform's PostgreSQL access, through database/sql
// so that it compiles without a driver; the programs choose one. Every read
// or write of tenant data goes through InTenant, which sets app.tenant_id
// for the transaction: row-level security then filters by tenant even if a
// query forgets to.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/auditlog"
)

type DB struct{ SQL *sql.DB }

var ErrNotFound = errors.New("not found")

// InTenant runs fn in a transaction scoped to one tenant.
func (d *DB) InTenant(ctx context.Context, tenant string, fn func(tx *sql.Tx) error) error {
	if tenant == "" {
		return errors.New("no tenant")
	}
	tx, err := d.SQL.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// RegisterInstallation creates the tenant for a new installation, or
// returns the existing one.
func (d *DB) RegisterInstallation(ctx context.Context, id int64, login string, account int64) (string, error) {
	var t string
	err := d.SQL.QueryRowContext(ctx, `SELECT register_installation($1, $2, $3)`, id, login, account).Scan(&t)
	return t, err
}

// InstallationTenant maps a webhook's installation to its tenant.
func (d *DB) InstallationTenant(ctx context.Context, id int64) (string, error) {
	var t sql.NullString
	if err := d.SQL.QueryRowContext(ctx, `SELECT installation_tenant($1)`, id).Scan(&t); err != nil {
		return "", err
	}
	if !t.Valid {
		return "", ErrNotFound
	}
	return t.String, nil
}

type TenantRef struct{ ID, Name string }

// TenantsForUser returns the tenants whose installations GitHub says the
// user can see.
func (d *DB) TenantsForUser(ctx context.Context, user int64, login string, insts []int64) ([]TenantRef, error) {
	arr := "{"
	for i, x := range insts {
		if i > 0 {
			arr += ","
		}
		arr += fmt.Sprint(x)
	}
	arr += "}"
	rows, err := d.SQL.QueryContext(ctx, `SELECT tenant_id, name FROM tenants_for_user($1, $2, $3::bigint[])`, user, login, arr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TenantRef
	for rows.Next() {
		var r TenantRef
		if err := rows.Scan(&r.ID, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FirstDelivery records a webhook delivery; false means it was seen before.
func (d *DB) FirstDelivery(ctx context.Context, id, event string) (bool, error) {
	res, err := d.SQL.ExecContext(ctx, `INSERT INTO webhook_delivery (id, event) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, event)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

type Repo struct {
	ID            int64
	Installation  int64
	FullName      string
	DefaultBranch string
}

func (d *DB) UpsertRepos(ctx context.Context, tenant string, repos []Repo) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		for _, r := range repos {
			if _, err := tx.ExecContext(ctx, `INSERT INTO repository (tenant_id, id, installation_id, full_name, default_branch)
				VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (tenant_id, id) DO UPDATE SET full_name = EXCLUDED.full_name, default_branch = EXCLUDED.default_branch, removed_at = NULL`,
				tenant, r.ID, r.Installation, r.FullName, r.DefaultBranch); err != nil {
				return err
			}
		}
		return nil
	})
}

// Repos lists a tenant's repositories that are still installed.
func (d *DB) Repos(ctx context.Context, tenant string) ([]Repo, error) {
	var out []Repo
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, installation_id, full_name, default_branch FROM repository WHERE removed_at IS NULL ORDER BY full_name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Repo
			if err := rows.Scan(&r.ID, &r.Installation, &r.FullName, &r.DefaultBranch); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// Finding is a stored finding (certificate or key exchange).
type Finding struct {
	ID       string          `json:"id"`
	RepoID   int64           `json:"repo_id,omitempty"`
	Source   string          `json:"source"`
	FID      string          `json:"fid"`
	Surface  string          `json:"surface"`
	Rule     string          `json:"rule"`
	Client   string          `json:"client"`
	Location json.RawMessage `json:"location"`
	Current  string          `json:"current"`
	Target   string          `json:"target,omitempty"`
	Status   string          `json:"status"`
	Due      *time.Time      `json:"due,omitempty"`
	Detail   json.RawMessage `json:"detail,omitempty"`
}

// SaveScan stores one repository scan: findings seen are inserted or
// refreshed; open findings of that repository not seen are resolved.
func (d *DB) SaveScan(ctx context.Context, tenant string, repo int64, sha string, fs []Finding, now time.Time) error {
	return d.SaveScanFrom(ctx, tenant, "repo", repo, sha, fs, now)
}

// SaveScanFrom is SaveScan for a source: "repo" (a GitHub repository) or
// "gitlab" (a GitLab project).
func (d *DB) SaveScanFrom(ctx context.Context, tenant, source string, repo int64, sha string, fs []Finding, now time.Time) error {
	if source != "repo" && source != "gitlab" {
		return fmt.Errorf("source %q", source)
	}
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		seen := []string{}
		for _, f := range fs {
			if f.Detail == nil {
				f.Detail = json.RawMessage(`{}`)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO finding (tenant_id, repo_id, source, fid, surface, rule, client, location, current, target, status, due, detail, last_seen)
				VALUES ($1, $2, $14, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10, $11, $12, $13)
				ON CONFLICT (tenant_id, source, fid) DO UPDATE SET rule = EXCLUDED.rule, location = EXCLUDED.location, current = EXCLUDED.current,
				  target = EXCLUDED.target, status = EXCLUDED.status, due = EXCLUDED.due, detail = EXCLUDED.detail, last_seen = EXCLUDED.last_seen, resolved_at = NULL`,
				tenant, repo, f.FID, f.Surface, f.Rule, f.Client, string(f.Location), f.Current, f.Target, f.Status, f.Due, string(f.Detail), now, source); err != nil {
				return err
			}
			seen = append(seen, f.FID)
		}
		b, _ := json.Marshal(seen)
		if _, err := tx.ExecContext(ctx, `UPDATE finding SET resolved_at = $3 WHERE repo_id = $1 AND source = $4 AND resolved_at IS NULL
			AND NOT (fid = ANY (ARRAY(SELECT jsonb_array_elements_text($2::jsonb))))`, repo, string(b), now, source); err != nil {
			return err
		}
		q := `UPDATE repository SET last_scanned_sha = $2 WHERE id = $1`
		if source == "gitlab" {
			q = `UPDATE gitlab_project SET last_scanned_sha = $2 WHERE id = $1`
		}
		_, err := tx.ExecContext(ctx, q, repo, sha)
		return err
	})
}

const findingCols = `id, COALESCE(repo_id, 0), source, fid, surface, rule, client, location, current, COALESCE(target, ''), status, due, detail`

func scanFinding(row interface{ Scan(...any) error }) (Finding, error) {
	var f Finding
	var loc, det []byte
	err := row.Scan(&f.ID, &f.RepoID, &f.Source, &f.FID, &f.Surface, &f.Rule, &f.Client, &loc, &f.Current, &f.Target, &f.Status, &f.Due, &det)
	f.Location, f.Detail = loc, det
	return f, err
}

// Queue lists a tenant's open findings: those that will fail first, then
// by due date, then those needing a decision.
func (d *DB) Queue(ctx context.Context, tenant string) ([]Finding, error) {
	var out []Finding
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+findingCols+` FROM finding WHERE resolved_at IS NULL AND status <> 'compliant'
			ORDER BY CASE status WHEN 'renewal-will-fail' THEN 0 WHEN 'affected' THEN 1 WHEN 'weak' THEN 2 WHEN 'change' THEN 3 WHEN 'assisted' THEN 4 WHEN 'unknown' THEN 5 ELSE 6 END,
			due NULLS LAST, rule, fid`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// OpenFindings is every finding not resolved, compliant ones included: the
// inventory, where Queue is the work.
func (d *DB) OpenFindings(ctx context.Context, tenant string) ([]Finding, error) {
	var out []Finding
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+findingCols+` FROM finding WHERE resolved_at IS NULL ORDER BY surface, fid`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// FindingByID reads one finding of the tenant; another tenant's ID is
// simply not found.
func (d *DB) FindingByID(ctx context.Context, tenant, id string) (Finding, error) {
	var f Finding
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		f, err = scanFinding(tx.QueryRowContext(ctx, `SELECT `+findingCols+` FROM finding WHERE id = $1`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return f, err
}

// Change is a planned or opened change.
type Change struct {
	ID        string          `json:"id"`
	FindingID string          `json:"finding_id"`
	Template  string          `json:"template"`
	Branch    string          `json:"branch"`
	Status    string          `json:"status"`
	Results   json.RawMessage `json:"results"`
	Diff      string          `json:"diff"`
	Files     json.RawMessage `json:"files"`
	CommitSHA string          `json:"commit_sha,omitempty"`
	PR        int             `json:"pr,omitempty"`
	Server    string          `json:"server,omitempty"`
	LabRun    string          `json:"lab_run,omitempty"`
}

func (d *DB) SaveChange(ctx context.Context, tenant string, c Change) (string, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		// A rescan plans the change again. It must not undo what happened
		// to it since: a merged change stays merged; an open pull request
		// stays open while the plan is the same, and when the plan changed
		// (the default branch moved) the change is offered again, keeping
		// its pull request and commit so that asking again updates them.
		// An open pull request whose plan is unchanged keeps its status
		// only while the new plan would still be opened (verified): if the
		// lab run behind it is withdrawn, the change says so.
		return tx.QueryRowContext(ctx, `INSERT INTO change (tenant_id, finding_id, template, branch, status, results, diff, files, server, lab_run)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), NULLIF($10, ''))
			ON CONFLICT (tenant_id, finding_id, template) DO UPDATE SET
			  status = CASE WHEN change.status = 'merged' THEN 'merged'
			                WHEN change.status = 'open' AND change.files = EXCLUDED.files AND EXCLUDED.status = 'verified' THEN 'open'
			                ELSE EXCLUDED.status END,
			  results = CASE WHEN change.status = 'merged' THEN change.results ELSE EXCLUDED.results END,
			  diff = CASE WHEN change.status = 'merged' THEN change.diff ELSE EXCLUDED.diff END,
			  files = CASE WHEN change.status = 'merged' THEN change.files ELSE EXCLUDED.files END,
			  server = CASE WHEN change.status = 'merged' THEN change.server ELSE EXCLUDED.server END,
			  lab_run = CASE WHEN change.status = 'merged' THEN change.lab_run ELSE EXCLUDED.lab_run END,
			  updated_at = now()
			RETURNING id`, tenant, c.FindingID, c.Template, c.Branch, c.Status, string(c.Results), c.Diff, string(c.Files), c.Server, c.LabRun).Scan(&id)
	})
	return id, err
}

func (d *DB) ChangeByID(ctx context.Context, tenant, id string) (Change, error) {
	var c Change
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var commit, server, run sql.NullString
		var pr sql.NullInt64
		var res, files []byte
		err := tx.QueryRowContext(ctx, `SELECT id, finding_id, template, branch, status, results, diff, files, commit_sha, pr_number, server, lab_run
			FROM change WHERE id = $1`, id).
			Scan(&c.ID, &c.FindingID, &c.Template, &c.Branch, &c.Status, &res, &c.Diff, &files, &commit, &pr, &server, &run)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		c.Results, c.Files, c.CommitSHA, c.PR, c.Server, c.LabRun = res, files, commit.String, int(pr.Int64), server.String, run.String
		return err
	})
	return c, err
}

// ChangeForFinding returns the latest change planned for a finding, or nil.
func (d *DB) ChangeForFinding(ctx context.Context, tenant, finding string) (*Change, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT id FROM change WHERE finding_id = $1 ORDER BY updated_at DESC LIMIT 1`, finding).Scan(&id)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c, err := d.ChangeByID(ctx, tenant, id)
	return &c, err
}

// ChangeStatus records a terminal state that is not a pull request:
// stale (the files moved on), blocked (a person's commit is on the branch,
// or the change touched a path the App never writes).
func (d *DB) ChangeStatus(ctx context.Context, tenant, id, status string) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE change SET status = $2, updated_at = now() WHERE id = $1`, id, status)
		return err
	})
}

func (d *DB) ChangeOpened(ctx context.Context, tenant, id, commit string, pr int) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var branch, was string
		if err := tx.QueryRowContext(ctx, `SELECT branch, status FROM change WHERE id = $1`, id).Scan(&branch, &was); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE change SET status = 'open', commit_sha = $2, pr_number = $3, updated_at = now() WHERE id = $1`, id, commit, pr); err != nil {
			return err
		}
		if was == "open" {
			return nil // updated, not opened
		}
		_, err := appendAudit(ctx, tx, tenant, time.Now(), auditlog.Event{Actor: Actor("system"), Action: "change.opened", Target: branch,
			Details: map[string]any{"change": id, "request": pr, "commit": commit}})
		return err
	})
}

// ChangeMerged marks the change on a branch merged and returns its ID.
func (d *DB) ChangeMerged(ctx context.Context, tenant, branch string) (string, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `UPDATE change SET status = 'merged', updated_at = now()
			WHERE branch = $1 AND pr_number IS NOT NULL AND status NOT IN ('merged', 'closed') RETURNING id`, branch).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, tenant, time.Now(), auditlog.Event{Actor: Actor("system"), Action: "change.closed", Target: branch,
			Details: map[string]any{"change": id, "outcome": "merged"}})
		return err
	})
	return id, err
}

// Job is one unit of work.
type Job struct {
	ID       int64
	Tenant   string
	Kind     string
	Key      string
	Payload  json.RawMessage
	Attempts int
}

// Enqueue adds a job unless one with the same kind and key exists.
func (d *DB) Enqueue(ctx context.Context, tenant, kind, key string, payload any) (bool, error) {
	b, _ := json.Marshal(payload)
	res, err := d.SQL.ExecContext(ctx, `INSERT INTO job (tenant_id, kind, key, payload) VALUES ($1, $2, $3, $4) ON CONFLICT (kind, key) DO NOTHING`,
		tenant, kind, key, string(b))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Claim leases the next ready job of the given kinds; a worker that dies
// loses the lease and another worker takes the job when it expires.
func (d *DB) Claim(ctx context.Context, kinds []string, lease time.Duration) (*Job, error) {
	b, _ := json.Marshal(kinds)
	var j Job
	var p []byte
	err := d.SQL.QueryRowContext(ctx, `UPDATE job SET locked_until = now() + $2::interval, attempts = attempts + 1
		WHERE id = (SELECT id FROM job WHERE done_at IS NULL AND run_after <= now() AND (locked_until IS NULL OR locked_until < now())
		            AND kind = ANY (ARRAY(SELECT jsonb_array_elements_text($1::jsonb)))
		            ORDER BY run_after, id LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING id, COALESCE(tenant_id::text, ''), kind, key, payload, attempts`, string(b), fmt.Sprintf("%d seconds", int(lease.Seconds()))).
		Scan(&j.ID, &j.Tenant, &j.Kind, &j.Key, &p, &j.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	j.Payload = p
	return &j, err
}

func (d *DB) Done(ctx context.Context, id int64) error {
	_, err := d.SQL.ExecContext(ctx, `UPDATE job SET done_at = now(), locked_until = NULL, last_error = NULL WHERE id = $1`, id)
	return err
}

// EnqueueAfter adds a job that becomes ready after delay, unless one with
// the same kind and key exists. Recurring work (the daily cloud scan, the
// probes that close evidence) is a chain of such jobs, each queuing the
// next, so nothing outside the queue has to remember a schedule. The delay
// counts on the database's clock, the one Claim reads.
func (d *DB) EnqueueAfter(ctx context.Context, tenant, kind, key string, payload any, delay time.Duration) (bool, error) {
	b, _ := json.Marshal(payload)
	res, err := d.SQL.ExecContext(ctx, `INSERT INTO job (tenant_id, kind, key, payload, run_after) VALUES ($1, $2, $3, $4, now() + $5::interval)
		ON CONFLICT (kind, key) DO NOTHING`,
		tenant, kind, key, string(b), fmt.Sprintf("%d seconds", int64(delay.Seconds())))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Retry releases the job with exponential backoff, or gives up after 8 attempts.
func (d *DB) Retry(ctx context.Context, j *Job, cause error) error {
	if j.Attempts >= 8 {
		_, err := d.SQL.ExecContext(ctx, `UPDATE job SET done_at = now(), locked_until = NULL, last_error = $2 WHERE id = $1`, j.ID, "gave up: "+cause.Error())
		return err
	}
	wait := time.Duration(1<<j.Attempts) * 30 * time.Second
	_, err := d.SQL.ExecContext(ctx, `UPDATE job SET run_after = now() + $2::interval, locked_until = NULL, last_error = $3 WHERE id = $1`,
		j.ID, fmt.Sprintf("%d seconds", int(wait.Seconds())), cause.Error())
	return err
}
