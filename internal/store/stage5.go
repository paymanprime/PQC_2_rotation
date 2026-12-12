package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/auditlog"
)

// --- Regions (S5.6) -----------------------------------------------------

// TenantRegion returns a tenant's region (us or eu).
func (d *DB) TenantRegion(ctx context.Context, tenant string) (string, error) {
	var r string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT region FROM tenant WHERE id = $1`, tenant).Scan(&r)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return r, err
}

// Directory reads the region an installation, connection or tenant
// belongs to ("github:<id>", "gitlab:<id>", "tenant:<id>").
func (d *DB) Directory(ctx context.Context, key string) (string, error) {
	var r string
	err := d.SQL.QueryRowContext(ctx, `SELECT region FROM region_directory WHERE key = $1`, key).Scan(&r)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return r, err
}

// SetDirectory records a key's region once; the first record stands, and
// the region recorded is returned.
func (d *DB) SetDirectory(ctx context.Context, key, region string) (string, error) {
	if _, err := d.SQL.ExecContext(ctx, `INSERT INTO region_directory (key, region) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, key, region); err != nil {
		return "", err
	}
	return d.Directory(ctx, key)
}

// --- Single sign-on (S5.3) ------------------------------------------------

// SSOConnection is a tenant's identity provider.
type SSOConnection struct {
	Issuer         string
	ClientID       string
	SecretSealed   []byte
	AllowedDomains []string
	Enforced       bool
	ChangedBy      string
	ChangedAt      time.Time
}

func (d *DB) SSO(ctx context.Context, tenant string) (SSOConnection, error) {
	var c SSOConnection
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var domains string
		err := tx.QueryRowContext(ctx, `SELECT issuer, client_id, secret_sealed, array_to_string(allowed_domains, ','), enforced, changed_by, changed_at FROM sso_connection`).
			Scan(&c.Issuer, &c.ClientID, &c.SecretSealed, &domains, &c.Enforced, &c.ChangedBy, &c.ChangedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err == nil && domains != "" {
			c.AllowedDomains = strings.Split(domains, ",")
		}
		return err
	})
	return c, err
}

// SetSSO stores a tenant's provider (enforcement off until a sign-in
// through it turns it on) and records the change in the evidence chain.
func (d *DB) SetSSO(ctx context.Context, tenant string, c SSOConnection, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sso_connection (tenant_id, issuer, client_id, secret_sealed, allowed_domains, enforced, changed_by, changed_at)
			VALUES ($1, $2, $3, $4, string_to_array($5, ','), false, $6, $7)
			ON CONFLICT (tenant_id) DO UPDATE SET issuer = EXCLUDED.issuer, client_id = EXCLUDED.client_id, secret_sealed = EXCLUDED.secret_sealed,
			  allowed_domains = EXCLUDED.allowed_domains, enforced = false, changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at`,
			tenant, c.Issuer, c.ClientID, c.SecretSealed, strings.Join(c.AllowedDomains, ","), c.ChangedBy, now); err != nil {
			return err
		}
		if _, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(c.ChangedBy), Action: "sso.connection_changed", Target: c.Issuer,
			Details: map[string]any{"client_id": c.ClientID, "allowed_domains": c.AllowedDomains}}); err != nil {
			return err
		}
		return accessChange(ctx, tx, tenant, "sso/connection", now,
			map[string]any{"what": "identity provider set", "issuer": c.Issuer, "client_id": c.ClientID, "allowed_domains": c.AllowedDomains, "by": c.ChangedBy, "enforced": false})
	})
}

// SetSSOEnforced turns enforcement on or off.
func (d *DB) SetSSOEnforced(ctx context.Context, tenant string, on bool, by string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE sso_connection SET enforced = $1, changed_by = $2, changed_at = $3`, on, by, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if _, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(by), Action: "sso.enforcement_changed", Details: map[string]any{"enforced": on}}); err != nil {
			return err
		}
		return accessChange(ctx, tx, tenant, "sso/enforced", now, map[string]any{"what": "single sign-on enforcement", "enforced": on, "by": by})
	})
}

// accessChange records who changed access to a tenant (ACC-2). The ref
// carries the time and a digest of the change, so two changes in the same
// instant are two records.
func accessChange(ctx context.Context, tx *sql.Tx, tenant, what string, now time.Time, body map[string]any) error {
	b, _ := json.Marshal(body)
	h := sha256.Sum256(b)
	ref := fmt.Sprintf("%s/%s/%s", what, now.UTC().Format(time.RFC3339Nano), hex.EncodeToString(h[:8]))
	_, err := appendEvidence(ctx, tx, tenant, "access.change", ref, now, body)
	return err
}

func hash32(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// PutPending keeps a sign-in between redirect and callback.
// Pending sign-ins older than an hour, used or not, are deleted as new
// ones start.
func (d *DB) PutPending(ctx context.Context, tenant, state, browser, nonce, verifier string) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sso_pending WHERE created_at < now() - interval '1 hour'`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO sso_pending (state_hash, tenant_id, browser_hash, nonce, verifier) VALUES ($1, $2, $3, $4, $5)`,
			hash32(state), tenant, hash32(browser), nonce, verifier)
		return err
	})
}

// Pending is a sign-in taken at its callback.
type Pending struct {
	Tenant, Nonce, Verifier string
	Created                 time.Time
}

// TakePending returns a pending sign-in once, to the browser that started
// it, within ten minutes; otherwise ErrNotFound.
func (d *DB) TakePending(ctx context.Context, state, browser string) (Pending, error) {
	var p Pending
	err := d.SQL.QueryRowContext(ctx, `SELECT tenant_id, nonce, verifier, created_at FROM sso_take_pending($1, $2)`, hash32(state), hash32(browser)).
		Scan(&p.Tenant, &p.Nonce, &p.Verifier, &p.Created)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// SSOIdentity is a person who signed in through the tenant's provider.
type SSOIdentity struct {
	Issuer, Subject, Email, Role string
	FirstLogin, LastLogin        time.Time
}

// SignedIn records a sign-in: a first one joins as a viewer. It returns
// the person's role.
//
// When the tenant provisions through SCIM (Stage 6), the directory decides
// instead: a person it does not list as active is refused
// (ErrNotProvisioned), and membership of its member group makes a member.
func (d *DB) SignedIn(ctx context.Context, tenant, issuer, subject, email string, now time.Time) (string, error) {
	var role string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `INSERT INTO sso_identity (tenant_id, issuer, subject, email, first_login, last_login) VALUES ($1, $2, $3, $4, $5, $5)
			ON CONFLICT (tenant_id, issuer, subject) DO UPDATE SET email = EXCLUDED.email, last_login = EXCLUDED.last_login RETURNING role`,
			tenant, issuer, subject, email, now).Scan(&role); err != nil {
			return err
		}
		r, err := scimRole(ctx, tx, email)
		if errors.Is(err, ErrNotFound) {
			return ErrNotProvisioned
		}
		if r != "" {
			role = r
		}
		return err
	})
	return role, err
}

// ErrNotProvisioned: the tenant's directory (SCIM) does not list the
// person as active.
var ErrNotProvisioned = errors.New("not provisioned by the organisation's directory")

// SSOIdentities lists the people who have signed in through the provider,
// each with the role that applies now: with SCIM (Stage 6) the directory's,
// and "no access" for someone it does not list as active.
func (d *DB) SSOIdentities(ctx context.Context, tenant string) ([]SSOIdentity, error) {
	var out []SSOIdentity
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT issuer, subject, email, role, first_login, last_login FROM sso_identity ORDER BY email`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var i SSOIdentity
			if err := rows.Scan(&i.Issuer, &i.Subject, &i.Email, &i.Role, &i.FirstLogin, &i.LastLogin); err != nil {
				rows.Close()
				return err
			}
			out = append(out, i)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for k := range out {
			role, err := scimRole(ctx, tx, out[k].Email)
			switch {
			case errors.Is(err, ErrNotFound):
				out[k].Role = "no access"
			case err != nil:
				return err
			case role != "":
				out[k].Role = role
			}
		}
		return nil
	})
	return out, err
}

// SetSSORole grants or takes back member rights, with a chain record.
func (d *DB) SetSSORole(ctx context.Context, tenant, issuer, subject, role, by string, now time.Time) error {
	if role != "viewer" && role != "member" {
		return fmt.Errorf("role %q", role)
	}
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var email string
		err := tx.QueryRowContext(ctx, `UPDATE sso_identity SET role = $3 WHERE issuer = $1 AND subject = $2 RETURNING email`, issuer, subject, role).Scan(&email)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(by), Action: "member.role_changed", Target: email,
			Details: map[string]any{"role": role, "issuer": issuer, "subject": subject}}); err != nil {
			return err
		}
		return accessChange(ctx, tx, tenant, "sso/role", now,
			map[string]any{"what": "role", "issuer": issuer, "subject": subject, "email": email, "role": role, "by": by})
	})
}

// TenantName reads a tenant's display name.
func (d *DB) TenantName(ctx context.Context, tenant string) (string, error) {
	var n string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT name FROM tenant WHERE id = $1 AND deleted_at IS NULL`, tenant).Scan(&n)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return n, err
}

// --- GitLab (S5.2) --------------------------------------------------------

// GitLabConnection is a group or project the tenant connected.
type GitLabConnection struct {
	ID            string     `json:"id"`
	BaseURL       string     `json:"base_url"`
	Namespace     string     `json:"namespace"`
	Kind          string     `json:"kind"`
	TokenSealed   []byte     `json:"-"`
	HookSealed    []byte     `json:"-"`
	SigningSealed []byte     `json:"-"`
	CAPEM         string     `json:"-"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	State         string     `json:"state"`
	Note          string     `json:"note"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
}

const glCols = `id, base_url, namespace, kind, token_sealed, hook_sealed, signing_sealed, COALESCE(ca_pem, ''), expires_at, state, note, created_by, created_at`

func scanGL(row interface{ Scan(...any) error }) (GitLabConnection, error) {
	var c GitLabConnection
	err := row.Scan(&c.ID, &c.BaseURL, &c.Namespace, &c.Kind, &c.TokenSealed, &c.HookSealed, &c.SigningSealed, &c.CAPEM, &c.ExpiresAt, &c.State, &c.Note, &c.CreatedBy, &c.CreatedAt)
	return c, err
}

// NewGitLabID is the id a connection will have, so its token can be
// sealed to it before the row exists.
func (d *DB) NewGitLabID(ctx context.Context) (string, error) {
	var id string
	err := d.SQL.QueryRowContext(ctx, `SELECT gen_random_uuid()::text`).Scan(&id)
	return id, err
}

func (d *DB) AddGitLabConnection(ctx context.Context, tenant string, c GitLabConnection) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO gitlab_connection (id, tenant_id, base_url, namespace, kind, token_sealed, signing_sealed, ca_pem, expires_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), $9, $10)`,
			c.ID, tenant, c.BaseURL, c.Namespace, c.Kind, c.TokenSealed, c.SigningSealed, c.CAPEM, c.ExpiresAt, c.CreatedBy)
		if err != nil && strings.Contains(err.Error(), "gitlab_connection_tenant_id_base_url_namespace_key") {
			return fmt.Errorf("%s on %s is already connected", c.Namespace, c.BaseURL)
		}
		if err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, tenant, time.Now(), auditlog.Event{Actor: Actor(c.CreatedBy), Action: "connection.added", Target: "gitlab " + c.Namespace,
			Details: map[string]any{"instance": c.BaseURL, "kind": c.Kind, "connection": c.ID}})
		return err
	})
}

func (d *DB) GitLabConnections(ctx context.Context, tenant string) ([]GitLabConnection, error) {
	var out []GitLabConnection
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+glCols+` FROM gitlab_connection WHERE state <> 'removed' ORDER BY created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanGL(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

func (d *DB) GitLabConnectionByID(ctx context.Context, tenant, id string) (GitLabConnection, error) {
	var c GitLabConnection
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		c, err = scanGL(tx.QueryRowContext(ctx, `SELECT `+glCols+` FROM gitlab_connection WHERE id::text = $1`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return c, err
}

// GitLabConnectionTenant finds a connection's tenant, through the
// crossing point: the webhook URL names the connection only.
func (d *DB) GitLabConnectionTenant(ctx context.Context, id string) (string, error) {
	var t sql.NullString
	if err := d.SQL.QueryRowContext(ctx, `SELECT gitlab_connection_tenant($1::uuid)::text`, id).Scan(&t); err != nil {
		if strings.Contains(err.Error(), "invalid input syntax for type uuid") {
			return "", ErrNotFound
		}
		return "", err
	}
	if !t.Valid {
		return "", ErrNotFound
	}
	return t.String, nil
}

// GitLabConnected records the outcome of connecting: the webhook secret
// the product registered, the token's expiry and a note for the board.
func (d *DB) GitLabConnected(ctx context.Context, tenant, id, state, note string, hookSealed []byte, expires *time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE gitlab_connection SET state = $2, note = $3, hook_sealed = COALESCE($4, hook_sealed), expires_at = COALESCE($5, expires_at)
			WHERE id = $1`, id, state, note, hookSealed, expires)
		return err
	})
}

// RemoveGitLabConnection stops using a connection; its projects' open
// findings are resolved.
func (d *DB) RemoveGitLabConnection(ctx context.Context, tenant, id, by string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var ns string
		if err := tx.QueryRowContext(ctx, `UPDATE gitlab_connection SET state = 'removed', token_sealed = '\x00', hook_sealed = NULL, signing_sealed = NULL
			WHERE id = $1 RETURNING namespace`, id).Scan(&ns); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(by), Action: "connection.removed", Target: "gitlab " + ns,
			Details: map[string]any{"connection": id}}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE gitlab_project SET removed_at = $2 WHERE connection_id = $1 AND removed_at IS NULL`, id, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE finding SET resolved_at = $2 WHERE source = 'gitlab' AND resolved_at IS NULL
			AND repo_id IN (SELECT id FROM gitlab_project WHERE connection_id = $1)`, id, now)
		return err
	})
}

// GitLabProject is a project a connection reaches.
type GitLabProject struct {
	ID             int64
	ConnectionID   string
	Path           string
	DefaultBranch  string
	WebURL         string
	HookID         int64
	LastScannedSHA string
	Removed        bool
}

// UpsertGitLabProjects records the projects a connection reaches now;
// those it no longer reaches are marked removed.
func (d *DB) UpsertGitLabProjects(ctx context.Context, tenant, conn string, ps []GitLabProject, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		ids := []int64{}
		for _, p := range ps {
			if _, err := tx.ExecContext(ctx, `INSERT INTO gitlab_project (tenant_id, id, connection_id, path, default_branch, web_url, hook_id)
				VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, 0))
				ON CONFLICT (tenant_id, id) DO UPDATE SET connection_id = EXCLUDED.connection_id, path = EXCLUDED.path,
				  default_branch = EXCLUDED.default_branch, web_url = EXCLUDED.web_url, hook_id = COALESCE(EXCLUDED.hook_id, gitlab_project.hook_id), removed_at = NULL`,
				tenant, p.ID, conn, p.Path, p.DefaultBranch, p.WebURL, p.HookID); err != nil {
				return err
			}
			ids = append(ids, p.ID)
		}
		b, _ := json.Marshal(ids)
		_, err := tx.ExecContext(ctx, `UPDATE gitlab_project SET removed_at = $3 WHERE connection_id = $1 AND removed_at IS NULL
			AND NOT (id = ANY (ARRAY(SELECT jsonb_array_elements_text($2::jsonb))::bigint[]))`, conn, string(b), now)
		return err
	})
}

func (d *DB) GitLabProjects(ctx context.Context, tenant string) ([]GitLabProject, error) {
	var out []GitLabProject
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, connection_id, path, default_branch, web_url, COALESCE(hook_id, 0), COALESCE(last_scanned_sha, ''), removed_at IS NOT NULL
			FROM gitlab_project ORDER BY path`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p GitLabProject
			if err := rows.Scan(&p.ID, &p.ConnectionID, &p.Path, &p.DefaultBranch, &p.WebURL, &p.HookID, &p.LastScannedSHA, &p.Removed); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

func (d *DB) GitLabProjectByID(ctx context.Context, tenant string, id int64) (GitLabProject, error) {
	ps, err := d.GitLabProjects(ctx, tenant)
	if err != nil {
		return GitLabProject{}, err
	}
	for _, p := range ps {
		if p.ID == id {
			return p, nil
		}
	}
	return GitLabProject{}, ErrNotFound
}

// FirstGitLabDelivery records a webhook delivery's id; false means it was
// processed before.
func (d *DB) FirstGitLabDelivery(ctx context.Context, id string) (bool, error) {
	res, err := d.SQL.ExecContext(ctx, `INSERT INTO gitlab_delivery (webhook_id) VALUES ($1) ON CONFLICT DO NOTHING`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// --- Release re-signing (S5.9) -------------------------------------------

// Release is a DSSE envelope submitted for the verifier matrix.
type Release struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Envelope  json.RawMessage `json:"envelope"`
	Keys      json.RawMessage `json:"keys"`
	Subjects  json.RawMessage `json:"subjects"`
	Matrix    json.RawMessage `json:"matrix,omitempty"`
	Alert     string          `json:"alert,omitempty"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
}

func (d *DB) AddRelease(ctx context.Context, tenant string, r Release) (string, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO resign_release (tenant_id, name, envelope, keys, subjects, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			tenant, r.Name, string(r.Envelope), string(r.Keys), string(r.Subjects), r.CreatedBy).Scan(&id)
	})
	return id, err
}

const relCols = `id, name, envelope, keys, subjects, matrix, COALESCE(alert, ''), created_by, created_at`

func scanRelease(row interface{ Scan(...any) error }) (Release, error) {
	var r Release
	var env, keys, subj, mat []byte
	err := row.Scan(&r.ID, &r.Name, &env, &keys, &subj, &mat, &r.Alert, &r.CreatedBy, &r.CreatedAt)
	r.Envelope, r.Keys, r.Subjects, r.Matrix = env, keys, subj, mat
	return r, err
}

func (d *DB) Releases(ctx context.Context, tenant string) ([]Release, error) {
	var out []Release
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+relCols+` FROM resign_release ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRelease(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (d *DB) ReleaseByID(ctx context.Context, tenant, id string) (Release, error) {
	var r Release
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		r, err = scanRelease(tx.QueryRowContext(ctx, `SELECT `+relCols+` FROM resign_release WHERE id::text = $1`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return r, err
}

// SaveReleaseMatrix stores the matrix and records it in the chain.
func (d *DB) SaveReleaseMatrix(ctx context.Context, tenant, id string, matrix json.RawMessage, alert string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var name string
		var subj []byte
		err := tx.QueryRowContext(ctx, `UPDATE resign_release SET matrix = $2, alert = NULLIF($3, '') WHERE id = $1 RETURNING name, subjects`,
			id, string(matrix), alert).Scan(&name, &subj)
		if err != nil {
			return err
		}
		h := sha256.Sum256(matrix)
		_, err = appendEvidence(ctx, tx, tenant, "resign.matrix", "resign/"+id+"/"+hex.EncodeToString(h[:8]), now,
			map[string]any{"release": id, "name": name, "subjects": json.RawMessage(subj), "matrix": matrix, "alert": alert})
		return err
	})
}

// --- Stage 5 helpers ------------------------------------------------------

// EnqueueSystem adds a job that belongs to no tenant: only
// region.redeliver, which runs before the installation has one here.
func (d *DB) EnqueueSystem(ctx context.Context, kind, key string, payload any) (bool, error) {
	b, _ := json.Marshal(payload)
	res, err := d.SQL.ExecContext(ctx, `INSERT INTO job (kind, key, payload) VALUES ($1, $2, $3) ON CONFLICT (kind, key) DO NOTHING`, kind, key, string(b))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SSOEnforced reports whether a tenant's members must sign in through its
// identity provider.
func (d *DB) SSOEnforced(ctx context.Context, tenant string) (bool, error) {
	var on bool
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT enforced FROM sso_connection`).Scan(&on)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return on, err
}

// SSORole reads a person's current role; ErrNotFound once they are gone
// (or the provider was replaced).
func (d *DB) SSORole(ctx context.Context, tenant, issuer, subject string) (string, error) {
	var role string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var email string
		err := tx.QueryRowContext(ctx, `SELECT i.role, i.email FROM sso_identity i JOIN sso_connection c ON c.tenant_id = i.tenant_id AND c.issuer = i.issuer
			WHERE i.issuer = $1 AND i.subject = $2`, issuer, subject).Scan(&role, &email)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		// With SCIM, the directory decides on every request: a person it
		// deactivated is signed out at once.
		r, err := scimRole(ctx, tx, email)
		if r != "" {
			role = r
		}
		return err
	})
	return role, err
}

// ForgetGitLabDelivery undoes FirstGitLabDelivery when handling failed,
// so GitLab's retry is processed.
func (d *DB) ForgetGitLabDelivery(ctx context.Context, id string) error {
	_, err := d.SQL.ExecContext(ctx, `DELETE FROM gitlab_delivery WHERE webhook_id = $1`, id)
	return err
}

// AddTenant creates a tenant with no GitHub installation (a GitLab-only
// customer), in this deployment's region. Operators only: cmd/migrate.
func (d *DB) AddTenant(ctx context.Context, name string) (string, error) {
	var id string
	err := d.SQL.QueryRowContext(ctx, `INSERT INTO tenant (name) VALUES ($1) RETURNING id`, name).Scan(&id)
	return id, err
}
