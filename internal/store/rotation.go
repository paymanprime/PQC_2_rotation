package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Rotation is a staged key rotation: an SSH host key, a token-signing key
// or a deploy key. Its stages are steps of a protocol, not traffic shares.
type Rotation struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"` // ssh-host-key, token-key, deploy-key
	RepoID    int64           `json:"repo_id"`
	Subject   string          `json:"subject"`
	Stage     int             `json:"stage"`
	State     string          `json:"state"` // running, waiting, done, stopped
	Plan      json.RawMessage `json:"plan"`
	Log       []RotationEvent `json:"log"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// RotationEvent is one line of a rotation's history.
type RotationEvent struct {
	At   time.Time `json:"at"`
	By   string    `json:"by,omitempty"`
	Text string    `json:"text"`
}

const rotationCols = `id, kind, repo_id, subject, stage, state, plan, log, created_by, created_at, updated_at`

func scanRotation(row interface{ Scan(...any) error }) (Rotation, error) {
	var r Rotation
	var plan, log []byte
	err := row.Scan(&r.ID, &r.Kind, &r.RepoID, &r.Subject, &r.Stage, &r.State, &plan, &log, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	r.Plan = plan
	json.Unmarshal(log, &r.Log)
	return r, err
}

// NewRotation records a rotation at stage 0.
func (d *DB) NewRotation(ctx context.Context, tenant, kind string, repo int64, subject string, plan json.RawMessage, by string) (string, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO rotation (tenant_id, kind, repo_id, subject, stage, plan, created_by) VALUES ($1, $2, $3, $4, 0, $5, $6) RETURNING id`,
			tenant, kind, repo, subject, string(plan), by).Scan(&id)
	})
	return id, err
}

func (d *DB) RotationByID(ctx context.Context, tenant, id string) (Rotation, error) {
	var r Rotation
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		r, err = scanRotation(tx.QueryRowContext(ctx, `SELECT `+rotationCols+` FROM rotation WHERE id::text = $1`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return r, err
}

// Rotations lists a tenant's rotations, newest first.
func (d *DB) Rotations(ctx context.Context, tenant string) ([]Rotation, error) {
	var out []Rotation
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+rotationCols+` FROM rotation ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRotation(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// UpdateRotation writes a rotation's stage, state and plan, and appends to
// its log. It refuses (ErrConflict) when the rotation is no longer at the
// stage the caller read, so two concurrent steps cannot both apply.
func (d *DB) UpdateRotation(ctx context.Context, tenant string, r Rotation, fromStage int, ev ...RotationEvent) error {
	if ev == nil {
		ev = []RotationEvent{}
	}
	lb, _ := json.Marshal(ev)
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var oldState string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM rotation WHERE id = $1 AND stage = $2`, r.ID, fromStage).Scan(&oldState); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrConflict
			}
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE rotation SET stage = $2, state = $3, plan = $4, log = log || $5::jsonb, updated_at = now()
			WHERE id = $1 AND stage = $6`, r.ID, r.Stage, r.State, string(r.Plan), string(lb), fromStage)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		// A new stage, or a rotation that finished or stopped, is a record
		// in the evidence chain.
		if r.Stage == fromStage && (r.State == oldState || (r.State != "done" && r.State != "stopped")) {
			return nil
		}
		at := time.Now()
		if len(ev) > 0 && !ev[len(ev)-1].At.IsZero() {
			at = ev[len(ev)-1].At
		}
		_, err = appendEvidence(ctx, tx, tenant, "rotation.stage", fmt.Sprintf("rotation/%s/stage/%d/%s", r.ID, r.Stage, r.State), at,
			map[string]any{"rotation": r.ID, "kind": r.Kind, "repo_id": r.RepoID, "subject": r.Subject, "from_stage": fromStage,
				"stage": r.Stage, "state": r.State, "plan": r.Plan, "events": ev})
		return err
	})
}

// ErrConflict: the row changed since it was read.
var ErrConflict = errors.New("changed since it was read: reload and try again")

// ClientSeen is one client identity's sessions in one read of a log.
type ClientSeen struct {
	ID          string
	First, Last time.Time
}

// SeeClients records client sightings for a host-key rotation: the last
// session before stage 1 began and the first session after it. Only
// identities and times are kept, never the log lines.
func (d *DB) SeeClients(ctx context.Context, tenant, rotation string, stage1 time.Time, seen []ClientSeen) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		for _, c := range seen {
			var before, after *time.Time
			if c.First.Before(stage1) {
				last := c.Last
				if !last.Before(stage1) {
					// Sessions on both sides of stage 1 in one read: the
					// last one before is unknown, the first one is a bound.
					last = c.First
				}
				before = &last
			}
			if !c.Last.Before(stage1) {
				first := c.First
				if first.Before(stage1) {
					first = stage1 // sometime at or after stage 1
				}
				after = &first
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO rotation_client (tenant_id, rotation_id, client_id, last_before, first_after) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (tenant_id, rotation_id, client_id) DO UPDATE SET
				  last_before = GREATEST(rotation_client.last_before, EXCLUDED.last_before),
				  first_after = LEAST(rotation_client.first_after, EXCLUDED.first_after)`,
				tenant, rotation, c.ID, before, after); err != nil {
				return err
			}
		}
		return nil
	})
}

// RotationClient is what is known of one client of a host-key rotation.
type RotationClient struct {
	ID         string     `json:"id"`
	LastBefore *time.Time `json:"last_before,omitempty"`
	FirstAfter *time.Time `json:"first_after,omitempty"`
}

func (d *DB) RotationClients(ctx context.Context, tenant, rotation string) ([]RotationClient, error) {
	var out []RotationClient
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT client_id, last_before, first_after FROM rotation_client WHERE rotation_id = $1 ORDER BY client_id`, rotation)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c RotationClient
			if err := rows.Scan(&c.ID, &c.LastBefore, &c.FirstAfter); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// RotationByBranch finds the rotation whose open stage's pull request is
// on a branch (merge webhooks name the branch).
func (d *DB) RotationByBranch(ctx context.Context, tenant, branch string) (Rotation, error) {
	var r Rotation
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		r, err = scanRotation(tx.QueryRowContext(ctx, `SELECT `+rotationCols+` FROM rotation WHERE plan->>'branch' = $1`, branch))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return r, err
}

// DeployKey is a deploy key as the last inventory found it.
type DeployKey struct {
	RepoID    int64     `json:"repo_id"`
	Repo      string    `json:"repo"`
	KeyID     int64     `json:"key_id"`
	Title     string    `json:"title"`
	KeyType   string    `json:"key_type"`
	Bits      int       `json:"bits"`
	ReadOnly  bool      `json:"read_only"`
	Status    string    `json:"status"`
	Reason    string    `json:"reason"`
	CheckedAt time.Time `json:"checked_at"`
}

// SetDeployKeys replaces a repository's inventory.
func (d *DB) SetDeployKeys(ctx context.Context, tenant string, repo int64, keys []DeployKey) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM deploy_key WHERE repo_id = $1`, repo); err != nil {
			return err
		}
		for _, k := range keys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO deploy_key (tenant_id, repo_id, key_id, title, key_type, bits, read_only, status, reason)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, tenant, repo, k.KeyID, k.Title, k.KeyType, k.Bits, k.ReadOnly, k.Status, k.Reason); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeployKeys lists the inventory, most urgent first: replace-now, then
// replace, keys that can write before read-only ones.
func (d *DB) DeployKeys(ctx context.Context, tenant string) ([]DeployKey, error) {
	var out []DeployKey
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT k.repo_id, r.full_name, k.key_id, k.title, k.key_type, k.bits, k.read_only, k.status, k.reason, k.checked_at
			FROM deploy_key k JOIN repository r ON r.tenant_id = k.tenant_id AND r.id = k.repo_id
			ORDER BY array_position(ARRAY['replace-now', 'replace', 'keep'], k.status), k.read_only, r.full_name, k.key_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k DeployKey
			if err := rows.Scan(&k.RepoID, &k.Repo, &k.KeyID, &k.Title, &k.KeyType, &k.Bits, &k.ReadOnly, &k.Status, &k.Reason, &k.CheckedAt); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}
