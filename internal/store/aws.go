package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

type AWSConnection struct {
	ID         string     `json:"id"`
	RoleARN    string     `json:"role_arn"`
	ExternalID string     `json:"external_id"`
	LastScan   *time.Time `json:"last_scan,omitempty"`
	Regions    []string   `json:"regions"`
	Removed    bool       `json:"removed,omitempty"`
}

// AddAWSConnection records a role the customer will create. The external
// identifier is generated here, never chosen by the customer, so a role
// trusting us for one tenant cannot be claimed by another.
func (d *DB) AddAWSConnection(ctx context.Context, tenant, roleARN string, regions ...string) (AWSConnection, error) {
	b := make([]byte, 16)
	rand.Read(b)
	if len(regions) == 0 {
		regions = []string{"us-east-1"}
	}
	c := AWSConnection{RoleARN: roleARN, ExternalID: "ap-" + hex.EncodeToString(b), Regions: regions}
	rj, _ := json.Marshal(regions)
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO aws_connection (tenant_id, role_arn, external_id, regions)
			VALUES ($1, $2, $3, ARRAY(SELECT jsonb_array_elements_text($4::jsonb))) RETURNING id`,
			tenant, roleARN, c.ExternalID, string(rj)).Scan(&c.ID)
	})
	return c, err
}

func (d *DB) AWSConnectionByID(ctx context.Context, tenant, id string) (AWSConnection, error) {
	var c AWSConnection
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var regions []byte
		var removed sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT id, role_arn, external_id, last_scan, array_to_json(regions), removed_at FROM aws_connection WHERE id = $1`, id).
			Scan(&c.ID, &c.RoleARN, &c.ExternalID, &c.LastScan, &regions, &removed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		json.Unmarshal(regions, &c.Regions)
		c.Removed = removed.Valid
		return err
	})
	return c, err
}

// SaveCloudScan stores one connection's inventory: findings seen are
// refreshed and this connection's open findings not seen are resolved.
func (d *DB) SaveCloudScan(ctx context.Context, tenant, conn string, fs []Finding, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		seen := []string{}
		for _, f := range fs {
			if f.Detail == nil {
				f.Detail = json.RawMessage(`{}`)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO finding (tenant_id, repo_id, source, fid, surface, rule, client, location, current, target, status, due, detail, last_seen)
				VALUES ($1, NULL, 'aws', $2, $3, $4, $5, $6, $7, NULLIF($8, ''), $9, $10, $11, $12)
				ON CONFLICT (tenant_id, source, fid) DO UPDATE SET rule = EXCLUDED.rule, location = EXCLUDED.location, current = EXCLUDED.current,
				  target = EXCLUDED.target, status = EXCLUDED.status, due = EXCLUDED.due, detail = EXCLUDED.detail, last_seen = EXCLUDED.last_seen, resolved_at = NULL`,
				tenant, f.FID, f.Surface, f.Rule, f.Client, string(f.Location), f.Current, f.Target, f.Status, f.Due, string(f.Detail), now); err != nil {
				return err
			}
			seen = append(seen, f.FID)
		}
		b, _ := json.Marshal(seen)
		if _, err := tx.ExecContext(ctx, `UPDATE finding SET resolved_at = $3 WHERE source = 'aws' AND location->>'connection' = $1 AND resolved_at IS NULL
			AND NOT (fid = ANY (ARRAY(SELECT jsonb_array_elements_text($2::jsonb))))`, conn, string(b), now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE aws_connection SET last_scan = $2 WHERE id = $1`, conn, now)
		return err
	})
}
