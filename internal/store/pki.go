package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// PKIGraph is the internal PKI one repository describes, from its last scan.
type PKIGraph struct {
	RepoID    int64
	Repo      string // owner/name
	SHA       string
	Graph     json.RawMessage
	ScannedAt time.Time
}

// SavePKIGraph replaces a repository's graph. An empty graph removes it.
func (d *DB) SavePKIGraph(ctx context.Context, tenant string, repo int64, sha string, graph json.RawMessage, now time.Time, empty bool) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if empty {
			_, err := tx.ExecContext(ctx, `DELETE FROM pki_graph WHERE repo_id = $1`, repo)
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO pki_graph (tenant_id, repo_id, sha, graph, scanned_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, repo_id) DO UPDATE SET sha = EXCLUDED.sha, graph = EXCLUDED.graph, scanned_at = EXCLUDED.scanned_at`,
			tenant, repo, sha, string(graph), now)
		return err
	})
}

// PKIGraphs lists the graphs of the tenant's repositories still installed.
func (d *DB) PKIGraphs(ctx context.Context, tenant string) ([]PKIGraph, error) {
	var out []PKIGraph
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT g.repo_id, r.full_name, g.sha, g.graph, g.scanned_at FROM pki_graph g
			JOIN repository r ON r.tenant_id = g.tenant_id AND r.id = g.repo_id WHERE r.removed_at IS NULL ORDER BY r.full_name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g PKIGraph
			var b []byte
			if err := rows.Scan(&g.RepoID, &g.Repo, &g.SHA, &b, &g.ScannedAt); err != nil {
				return err
			}
			g.Graph = b
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// PKIPlan is one move of a PKI to a new root or issuer.
type PKIPlan struct {
	ID        string          `json:"id"`
	Step      int             `json:"step"`
	Plan      json.RawMessage `json:"plan"`
	NewPEM    string          `json:"new_pem,omitempty"`
	PRs       []PKIPR         `json:"prs"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// PKIPR is a pull request a step opened.
type PKIPR struct {
	Step     int        `json:"step"`
	Repo     string     `json:"repo"`
	RepoID   int64      `json:"repo_id"`
	Branch   string     `json:"branch"`
	Number   int        `json:"number"`
	Commit   string     `json:"commit"`
	Files    []string   `json:"files"`
	MergedAt *time.Time `json:"merged_at,omitempty"`
}

const pkiCols = `id, step, plan, COALESCE(new_pem, ''), prs, created_by, created_at, updated_at`

func scanPKIPlan(row interface{ Scan(...any) error }) (PKIPlan, error) {
	var p PKIPlan
	var plan, prs []byte
	err := row.Scan(&p.ID, &p.Step, &plan, &p.NewPEM, &prs, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt)
	p.Plan = plan
	json.Unmarshal(prs, &p.PRs)
	return p, err
}

// NewPKIPlan records a plan in step 1 and its first evidence record, in
// one transaction.
func (d *DB) NewPKIPlan(ctx context.Context, tenant string, plan json.RawMessage, by string, now time.Time, ev func(id string) (kind, ref string, body any)) (string, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `INSERT INTO pki_plan (tenant_id, step, plan, created_by, created_at, updated_at) VALUES ($1, 1, $2, $3, $4, $4) RETURNING id`,
			tenant, string(plan), by, now).Scan(&id); err != nil {
			return err
		}
		if ev != nil {
			kind, ref, body := ev(id)
			if _, err := appendEvidence(ctx, tx, tenant, kind, ref, now, body); err != nil {
				return err
			}
		}
		return nil
	})
	return id, err
}

func (d *DB) PKIPlanByID(ctx context.Context, tenant, id string) (PKIPlan, error) {
	var p PKIPlan
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		p, err = scanPKIPlan(tx.QueryRowContext(ctx, `SELECT `+pkiCols+` FROM pki_plan WHERE id::text = $1`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return p, err
}

func (d *DB) PKIPlans(ctx context.Context, tenant string) ([]PKIPlan, error) {
	var out []PKIPlan
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+pkiCols+` FROM pki_plan ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			p, err := scanPKIPlan(rows)
			if err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// Evidence is a record to append with a state change.
type ChainAppend struct {
	Kind, Ref string
	Body      any
}

// UpdatePKIPlan writes a plan read at updatedAt, refusing (ErrConflict)
// if it changed since, and appends its evidence records in the same
// transaction.
func (d *DB) UpdatePKIPlan(ctx context.Context, tenant string, p PKIPlan, read time.Time, now time.Time, ev ...ChainAppend) error {
	prs, _ := json.Marshal(p.PRs)
	if p.PRs == nil {
		prs = []byte("[]")
	}
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE pki_plan SET step = $2, plan = $3, new_pem = NULLIF($4, ''), prs = $5, updated_at = $6
			WHERE id = $1 AND updated_at = $7`, p.ID, p.Step, string(p.Plan), p.NewPEM, string(prs), now, read)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		for _, e := range ev {
			if _, err := appendEvidence(ctx, tx, tenant, e.Kind, e.Ref, now, e.Body); err != nil {
				return err
			}
		}
		return nil
	})
}

// PKIPlanByBranch finds the plan that opened a pull request on a branch.
func (d *DB) PKIPlanByBranch(ctx context.Context, tenant, branch string) (PKIPlan, error) {
	var p PKIPlan
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		p, err = scanPKIPlan(tx.QueryRowContext(ctx, `SELECT `+pkiCols+` FROM pki_plan
			WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(prs) e WHERE e->>'branch' = $1) LIMIT 1`, branch))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return p, err
}

// PlannerSetting says whether the planner may run for a tenant.
type PlannerSetting struct {
	Enabled   bool
	ChangedBy string
	ChangedAt time.Time
}

func (d *DB) Planner(ctx context.Context, tenant string) (PlannerSetting, error) {
	var s PlannerSetting
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT enabled, changed_by, changed_at FROM planner_setting`).Scan(&s.Enabled, &s.ChangedBy, &s.ChangedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // off by default
		}
		return err
	})
	return s, err
}

// SetPlanner turns the planner on or off and records who did, in the
// evidence chain too.
func (d *DB) SetPlanner(ctx context.Context, tenant string, on bool, by string, now time.Time, providers []string) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO planner_setting (tenant_id, enabled, changed_by, changed_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled, changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at`,
			tenant, on, by, now); err != nil {
			return err
		}
		if providers == nil {
			providers = []string{}
		}
		_, err := appendEvidence(ctx, tx, tenant, "planner.setting", fmt.Sprintf("planner/setting/%s/%v/%s", now.UTC().Format(time.RFC3339Nano), on, by), now,
			map[string]any{"enabled": on, "by": by, "providers": providers})
		return err
	})
}

// PlannerCall is one model call, as the gateway recorded it.
type PlannerCall struct {
	At           time.Time
	Provider     string
	Prompt       string
	InputTokens  int
	OutputTokens int
	Latency      time.Duration
	Refused      bool
	Error        string
	Redactions   int
}

func (d *DB) AddPlannerCalls(ctx context.Context, tenant string, calls []PlannerCall) error {
	if len(calls) == 0 {
		return nil
	}
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		for _, c := range calls {
			if _, err := tx.ExecContext(ctx, `INSERT INTO planner_call (tenant_id, at, provider, prompt, input_tokens, output_tokens, latency_ms, refused, error, redactions)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10)`, tenant, c.At, c.Provider, c.Prompt, c.InputTokens, c.OutputTokens,
				c.Latency.Milliseconds(), c.Refused, c.Error, c.Redactions); err != nil {
				return err
			}
		}
		return nil
	})
}

// PlannerCalls lists the tenant's calls since a time, newest first.
func (d *DB) PlannerCalls(ctx context.Context, tenant string, since time.Time) ([]PlannerCall, error) {
	var out []PlannerCall
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT at, provider, prompt, input_tokens, output_tokens, latency_ms, refused, COALESCE(error, ''), redactions
			FROM planner_call WHERE at >= $1 ORDER BY at DESC, id DESC`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c PlannerCall
			var ms int64
			if err := rows.Scan(&c.At, &c.Provider, &c.Prompt, &c.InputTokens, &c.OutputTokens, &ms, &c.Refused, &c.Error, &c.Redactions); err != nil {
				return err
			}
			c.Latency = time.Duration(ms) * time.Millisecond
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Readiness is one relying party's result against an ML-DSA test
// hierarchy, recorded before a move.
type Readiness struct {
	Workload string    `json:"workload"`
	OK       bool      `json:"ok"`
	Through  string    `json:"through"`
	Detail   string    `json:"detail"`
	SetBy    string    `json:"set_by"`
	SetAt    time.Time `json:"set_at"`
}

// SetReadiness records a result, and its evidence record, together.
func (d *DB) SetReadiness(ctx context.Context, tenant string, r Readiness) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO pki_readiness (tenant_id, workload, ok, through, detail, set_by, set_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, workload) DO UPDATE SET ok = EXCLUDED.ok, through = EXCLUDED.through, detail = EXCLUDED.detail,
			  set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`, tenant, r.Workload, r.OK, r.Through, r.Detail, r.SetBy, r.SetAt); err != nil {
			return err
		}
		rb, _ := json.Marshal(r)
		h := sha256.Sum256(rb)
		_, err := appendEvidence(ctx, tx, tenant, "pki.readiness", "pki/readiness/"+r.Workload+"/"+hex.EncodeToString(h[:8]), r.SetAt, r)
		return err
	})
}

func (d *DB) Readiness(ctx context.Context, tenant string) (map[string]Readiness, error) {
	out := map[string]Readiness{}
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT workload, ok, through, detail, set_by, set_at FROM pki_readiness`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Readiness
			if err := rows.Scan(&r.Workload, &r.OK, &r.Through, &r.Detail, &r.SetBy, &r.SetAt); err != nil {
				return err
			}
			out[r.Workload] = r
		}
		return rows.Err()
	})
	return out, err
}
