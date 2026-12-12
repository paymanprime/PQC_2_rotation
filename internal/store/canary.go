package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Canary is a staged rollout being watched.
type Canary struct {
	ID        string          `json:"id"`
	ChangeID  string          `json:"change_id"`
	Spec      json.RawMessage `json:"spec"`
	Plan      json.RawMessage `json:"plan"`
	Cursors   json.RawMessage `json:"cursors"`
	State     string          `json:"state"`
	Note      string          `json:"note,omitempty"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

const canaryCols = `id, change_id, spec, plan, cursors, state, COALESCE(note, ''), created_by, created_at, updated_at`

func scanCanary(row interface{ Scan(...any) error }) (Canary, error) {
	var c Canary
	var spec, plan, cur []byte
	err := row.Scan(&c.ID, &c.ChangeID, &spec, &plan, &cur, &c.State, &c.Note, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	c.Spec, c.Plan, c.Cursors = spec, plan, cur
	return c, err
}

// NewCanary records a canary for a change.
func (d *DB) NewCanary(ctx context.Context, tenant, change string, spec, plan json.RawMessage, by string) (string, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO canary (tenant_id, change_id, spec, plan, state, created_by) VALUES ($1, $2, $3, $4, 'marking', $5) RETURNING id`,
			tenant, change, string(spec), string(plan), by).Scan(&id)
	})
	return id, err
}

func (d *DB) CanaryByID(ctx context.Context, tenant, id string) (Canary, error) {
	var c Canary
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		c, err = scanCanary(tx.QueryRowContext(ctx, `SELECT `+canaryCols+` FROM canary WHERE id = $1`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return c, err
}

// Canaries lists a tenant's canaries, newest first; for one change when
// change is not empty.
func (d *DB) Canaries(ctx context.Context, tenant, change string) ([]Canary, error) {
	var out []Canary
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+canaryCols+` FROM canary WHERE $1 = '' OR change_id::text = $1 ORDER BY created_at DESC`, change)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanCanary(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// UpdateCanary writes a canary's spec, plan, cursors, state and note.
func (d *DB) UpdateCanary(ctx context.Context, tenant string, c Canary) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE canary SET spec = $2, plan = $3, cursors = $4, state = $5, note = NULLIF($6, ''), updated_at = now() WHERE id = $1`,
			c.ID, string(c.Spec), string(c.Plan), string(c.Cursors), c.State, c.Note)
		return err
	})
}

// AddCanaryWindow stores one window; a window already stored (a job run
// twice) is left as it was, and false is returned.
func (d *DB) AddCanaryWindow(ctx context.Context, tenant, canary string, step, n int, soak bool, windows json.RawMessage) (bool, error) {
	added := false
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO canary_window (tenant_id, canary_id, step, n, soak, windows) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT DO NOTHING`, tenant, canary, step, n, soak, string(windows))
		if err != nil {
			return err
		}
		k, _ := res.RowsAffected()
		added = k == 1
		return nil
	})
	return added, err
}

// CanaryWindows returns a step's windows in order: two-arm or soak.
func (d *DB) CanaryWindows(ctx context.Context, tenant, canary string, step int, soak bool) ([]json.RawMessage, error) {
	var out []json.RawMessage
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT windows FROM canary_window WHERE canary_id = $1 AND step = $2 AND soak = $3 ORDER BY n`, canary, step, soak)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// CanaryDecision is one decision with the counts behind it.
type CanaryDecision struct {
	ID        string          `json:"id"`
	ChangeID  string          `json:"change_id"`
	CanaryID  string          `json:"canary_id"`
	Step      int             `json:"step"`
	Action    string          `json:"action"`
	Reason    string          `json:"reason"`
	LLR       float64         `json:"llr"`
	Totals    json.RawMessage `json:"totals"`
	Windows   int             `json:"windows"`
	Judged    string          `json:"judged,omitempty"`
	JudgedBy  string          `json:"judged_by,omitempty"`
	DecidedAt time.Time       `json:"decided_at"`
}

// AddCanaryDecision records a decision once per canary, step and action.
func (d *DB) AddCanaryDecision(ctx context.Context, tenant string, c CanaryDecision) (bool, error) {
	added := false
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO canary_decision (tenant_id, change_id, canary_id, step, action, reason, llr, totals, windows)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
			tenant, c.ChangeID, c.CanaryID, c.Step, c.Action, c.Reason, c.LLR, string(c.Totals), c.Windows)
		if err != nil {
			return err
		}
		k, _ := res.RowsAffected()
		added = k == 1
		if !added {
			return nil
		}
		at := c.DecidedAt
		if at.IsZero() {
			at = time.Now()
		}
		_, err = appendEvidence(ctx, tx, tenant, "canary.decision", fmt.Sprintf("canary/%s/%d/%s", c.CanaryID, c.Step, c.Action), at,
			map[string]any{"canary": c.CanaryID, "change": c.ChangeID, "step": c.Step, "action": c.Action, "reason": c.Reason,
				"llr": c.LLR, "totals": c.Totals, "windows": c.Windows})
		return err
	})
	return added, err
}

// CanaryDecisions lists a tenant's decisions, newest first; for one canary
// when canary is not empty.
func (d *DB) CanaryDecisions(ctx context.Context, tenant, canary string) ([]CanaryDecision, error) {
	var out []CanaryDecision
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, change_id, canary_id, step, action, reason, llr, totals, windows, COALESCE(judged, ''), COALESCE(judged_by, ''), decided_at
			FROM canary_decision WHERE $1 = '' OR canary_id::text = $1 ORDER BY decided_at DESC`, canary)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c CanaryDecision
			var tot []byte
			if err := rows.Scan(&c.ID, &c.ChangeID, &c.CanaryID, &c.Step, &c.Action, &c.Reason, &c.LLR, &tot, &c.Windows, &c.Judged, &c.JudgedBy, &c.DecidedAt); err != nil {
				return err
			}
			c.Totals = tot
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// JudgeDecision records whether a person found a decision right or
// unnecessary, after looking at its counts.
func (d *DB) JudgeDecision(ctx context.Context, tenant, id, judged, by string) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE canary_decision SET judged = $2, judged_by = $3 WHERE id = $1`, id, judged, by)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}
