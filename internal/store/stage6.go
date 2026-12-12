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
	"regexp"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/auditlog"
	"github.com/paymanprime/rotation_pqc/internal/scim"
)

// --- The tenant audit log (S6.6) -----------------------------------------

// Actor names who did something, from the "by" strings the store is given:
// "operator" is the company's staff, a known service name is the system,
// anything else a person.
func Actor(by string) auditlog.Actor {
	switch by {
	case "operator":
		return auditlog.Actor{Kind: "support", ID: "operator"}
	case "", "system", "worker":
		return auditlog.Actor{Kind: "system", ID: "autopilot"}
	case "scim":
		return auditlog.Actor{Kind: "scim", ID: "identity provider"}
	}
	if strings.HasPrefix(by, "staff:") {
		return auditlog.Actor{Kind: "support", ID: by}
	}
	return auditlog.Actor{Kind: "user", ID: by}
}

var ticketRe = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,15}-[0-9]{1,9}$`)

// SupportAccess records that one of the company's staff is about to open
// a tenant's data, with the ticket that asked for it (SUP-1). It is
// written before access is granted, so a session without its event is an
// exception in the weekly check.
func (d *DB) SupportAccess(ctx context.Context, tenant, person, ticket, reason string, now time.Time) (int, error) {
	if !ticketRe.MatchString(ticket) {
		return 0, fmt.Errorf("ticket %q: expected a ticket key such as SUP-1042", ticket)
	}
	if person == "" || strings.ContainsAny(person, " \t\n") {
		return 0, fmt.Errorf("person %q: one word, the staff member's sign-in name", person)
	}
	if strings.TrimSpace(reason) == "" {
		return 0, errors.New("a reason is required")
	}
	return d.Audit(ctx, tenant, now, auditlog.Event{Actor: Actor("staff:" + person), Action: "support.access", Target: "tenant",
		Details: map[string]any{"ticket": ticket, "reason": reason}})
}

// lockAudit serialises a tenant's audit writers until the transaction
// ends, as lockChain does for the evidence chain.
func lockAudit(ctx context.Context, tx *sql.Tx, tenant string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit:' || $1, 0))`, tenant)
	return err
}

// appendAudit writes an event inside the caller's transaction, so the
// change and its audit record commit together or not at all.
func appendAudit(ctx context.Context, tx *sql.Tx, tenant string, at time.Time, e auditlog.Event) (int, error) {
	if err := auditlog.Check(e); err != nil {
		return 0, err
	}
	at = at.UTC().Truncate(time.Microsecond)
	if err := lockAudit(ctx, tx, tenant); err != nil {
		return 0, err
	}
	var seq int
	var h []byte
	var prev [32]byte
	err := tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit_event ORDER BY seq DESC LIMIT 1`).Scan(&seq, &h)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	copy(prev[:], h)
	line, hash, err := auditlog.Line(tenant, seq+1, prev, at, e)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_event (tenant_id, seq, action, at, line, prev, hash) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		tenant, seq+1, e.Action, at, line, prev[:], hash[:])
	return seq + 1, err
}

// Audit records one event in its own transaction.
func (d *DB) Audit(ctx context.Context, tenant string, at time.Time, e auditlog.Event) (int, error) {
	var seq int
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		seq, err = appendAudit(ctx, tx, tenant, at, e)
		return err
	})
	return seq, err
}

// AuditEvent is one record as the API serves it: the canonical line.
type AuditEvent struct {
	Seq    int
	Action string
	At     time.Time
	Line   json.RawMessage
}

// AuditPage returns up to limit events after sequence number after, and
// the tenant's last sequence number. A position, not an offset: events
// appended while a client pages do not shift what it reads.
func (d *DB) AuditPage(ctx context.Context, tenant string, after, limit int) ([]AuditEvent, int, error) {
	var out []AuditEvent
	last := 0
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(seq), 0) FROM audit_event`).Scan(&last); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT seq, action, at, line FROM audit_event WHERE seq > $1 ORDER BY seq LIMIT $2`, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditEvent
			var line []byte
			if err := rows.Scan(&e.Seq, &e.Action, &e.At, &line); err != nil {
				return err
			}
			e.Line = line
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, last, err
}

// AuditRange returns events from..to as lines and the hash before from.
func (d *DB) AuditRange(ctx context.Context, tenant string, from, to int) ([32]byte, [][]byte, error) {
	var prev [32]byte
	var lines [][]byte
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT seq, line, prev FROM audit_event WHERE seq BETWEEN $1 AND $2 ORDER BY seq`, from, to)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var seq int
			var line, p []byte
			if err := rows.Scan(&seq, &line, &p); err != nil {
				return err
			}
			if seq == from {
				copy(prev[:], p)
			}
			lines = append(lines, line)
		}
		return rows.Err()
	})
	if err == nil && len(lines) != to-from+1 {
		err = fmt.Errorf("audit: %d events in %d..%d", len(lines), from, to)
	}
	return prev, lines, err
}

// AuditHead is the last sequence number and hash of a tenant's audit log.
func (d *DB) AuditHead(ctx context.Context, tenant string) (int, [32]byte, error) {
	var seq int
	var h []byte
	var out [32]byte
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit_event ORDER BY seq DESC LIMIT 1`).Scan(&seq, &h)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	copy(out[:], h)
	return seq, out, err
}

// AuditRecipient is where a tenant's exports go.
type AuditRecipient struct {
	PublicKey []byte
	Bucket    string
	Region    string
	AccountID string
	AddedBy   string
	AddedAt   time.Time
}

func (d *DB) AuditRecipientFor(ctx context.Context, tenant string) (AuditRecipient, error) {
	var r AuditRecipient
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT public_key, bucket, region, account_id, added_by, added_at FROM audit_recipient`).
			Scan(&r.PublicKey, &r.Bucket, &r.Region, &r.AccountID, &r.AddedBy, &r.AddedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return r, err
}

func (d *DB) SetAuditRecipient(ctx context.Context, tenant string, r AuditRecipient, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_recipient (tenant_id, public_key, bucket, region, account_id, added_by, added_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (tenant_id) DO UPDATE SET public_key = EXCLUDED.public_key, bucket = EXCLUDED.bucket,
			region = EXCLUDED.region, account_id = EXCLUDED.account_id, added_by = EXCLUDED.added_by, added_at = EXCLUDED.added_at`,
			tenant, r.PublicKey, r.Bucket, r.Region, r.AccountID, r.AddedBy, now); err != nil {
			return err
		}
		k := sha256.Sum256(r.PublicKey)
		_, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(r.AddedBy), Action: "settings.changed", Target: "audit export",
			Details: map[string]any{"bucket": r.Bucket, "region": r.Region, "account": r.AccountID, "key_sha256": hex.EncodeToString(k[:])}})
		return err
	})
}

// AuditExportRow is one batch written to the customer's bucket.
type AuditExportRow struct {
	From, To  int
	ObjectKey string
	Manifest  json.RawMessage
	CreatedAt time.Time
}

// LastAuditExport is the last sequence number exported (0 for none).
func (d *DB) LastAuditExport(ctx context.Context, tenant string) (int, error) {
	n := 0
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT COALESCE(max(to_seq), 0) FROM audit_export`).Scan(&n)
	})
	return n, err
}

// AddAuditExport records a batch written, with an export.created event.
func (d *DB) AddAuditExport(ctx context.Context, tenant string, e AuditExportRow, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_export (tenant_id, from_seq, to_seq, manifest, object_key, created_at) VALUES ($1, $2, $3, $4, $5, $6)`,
			tenant, e.From, e.To, string(e.Manifest), e.ObjectKey, now); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor("system"), Action: "export.created", Target: e.ObjectKey,
			Details: map[string]any{"kind": "audit", "from": e.From, "to": e.To}})
		return err
	})
}

func (d *DB) AuditExports(ctx context.Context, tenant string, limit int) ([]AuditExportRow, error) {
	var out []AuditExportRow
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT from_seq, to_seq, object_key, manifest, created_at FROM audit_export ORDER BY from_seq DESC LIMIT $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditExportRow
			var m []byte
			if err := rows.Scan(&e.From, &e.To, &e.ObjectKey, &m, &e.CreatedAt); err != nil {
				return err
			}
			e.Manifest = m
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// --- API tokens -------------------------------------------------------------

type APIToken struct {
	ID, Name, Scope, CreatedBy string
	CreatedAt                  time.Time
	LastUsed, RevokedAt        *time.Time
}

func tokenHash(tok string) []byte { h := sha256.Sum256([]byte(tok)); return h[:] }

// CreateAPIToken makes a token and returns its ID and the token, which is
// shown once; only its hash is kept.
func (d *DB) CreateAPIToken(ctx context.Context, tenant, name, scope, by string, now time.Time) (string, string, error) {
	b := make([]byte, 32)
	rand.Read(b)
	tok := "apt_" + hex.EncodeToString(b)
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `INSERT INTO api_token (tenant_id, token_sha256, name, scope, created_by, created_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			tenant, tokenHash(tok), name, scope, by, now).Scan(&id); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(by), Action: "settings.changed", Target: "api token " + name,
			Details: map[string]any{"what": "API token created", "scope": scope, "id": id}})
		return err
	})
	return id, tok, err
}

func (d *DB) APITokens(ctx context.Context, tenant string) ([]APIToken, error) {
	var out []APIToken
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, name, scope, created_by, created_at, last_used, revoked_at FROM api_token ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t APIToken
			if err := rows.Scan(&t.ID, &t.Name, &t.Scope, &t.CreatedBy, &t.CreatedAt, &t.LastUsed, &t.RevokedAt); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

func (d *DB) RevokeAPIToken(ctx context.Context, tenant, id, by string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var name string
		err := tx.QueryRowContext(ctx, `UPDATE api_token SET revoked_at = $2 WHERE id::text = $1 AND revoked_at IS NULL RETURNING name`, id, now).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(by), Action: "settings.changed", Target: "api token " + name,
			Details: map[string]any{"what": "API token revoked", "id": id}})
		return err
	})
}

// APITokenTenant finds the tenant a token opens for a scope, through the
// crossing point; ErrNotFound for an unknown, revoked or other-scope token.
func (d *DB) APITokenTenant(ctx context.Context, token, scope string) (string, string, error) {
	var t, id sql.NullString
	err := d.SQL.QueryRowContext(ctx, `SELECT tenant_id::text, token_id::text FROM api_token_tenant($1, $2)`, tokenHash(token), scope).Scan(&t, &id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !t.Valid {
		return "", "", ErrNotFound
	}
	return t.String, id.String, err
}

// --- SCIM (S6.5) --------------------------------------------------------------

type SCIMStatus struct {
	MemberGroup string
	ChangedBy   string
	ChangedAt   time.Time
	Tokens      int
	Users       int
	Active      int
}

// SCIM reads whether provisioning is on (ErrNotFound when it is not).
func (d *DB) SCIM(ctx context.Context, tenant string) (SCIMStatus, error) {
	var s SCIMStatus
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT member_group, changed_by, changed_at FROM scim_config`).Scan(&s.MemberGroup, &s.ChangedBy, &s.ChangedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM scim_token WHERE revoked_at IS NULL),
			(SELECT count(*) FROM scim_user), (SELECT count(*) FROM scim_user WHERE active)`).Scan(&s.Tokens, &s.Users, &s.Active)
	})
	return s, err
}

// EnableSCIM turns provisioning on (or changes the member group) and makes
// a new token, returned once. From then on the directory decides who may
// sign in through the identity provider.
func (d *DB) EnableSCIM(ctx context.Context, tenant, memberGroup, by string, now time.Time) (string, error) {
	tok := scim.NewToken()
	h := scim.HashToken(tok)
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO scim_config (tenant_id, member_group, changed_by, changed_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET member_group = EXCLUDED.member_group, changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at`,
			tenant, memberGroup, by, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO scim_token (tenant_id, token_sha256, created_by, created_at) VALUES ($1, $2, $3, $4)`, tenant, h[:], by, now); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(by), Action: "settings.changed", Target: "scim",
			Details: map[string]any{"what": "SCIM token created", "member_group": memberGroup}})
		return err
	})
	return tok, err
}

// RevokeSCIMTokens revokes every provisioning token; the directory stays.
func (d *DB) RevokeSCIMTokens(ctx context.Context, tenant, by string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE scim_token SET revoked_at = $1 WHERE revoked_at IS NULL`, now); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(by), Action: "settings.changed", Target: "scim",
			Details: map[string]any{"what": "SCIM tokens revoked"}})
		return err
	})
}

// SCIMUser is a provisioned person as the board lists them.
type SCIMUser struct {
	ID, UserName, Email string
	Active, Member      bool
}

func (d *DB) SCIMUsers(ctx context.Context, tenant string, limit int) ([]SCIMUser, error) {
	var out []SCIMUser
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT u.id, u.user_name, COALESCE(u.email, ''), u.active,
			EXISTS (SELECT 1 FROM scim_group g, scim_config c WHERE u.id = ANY (g.members) AND lower(g.display_name) = lower(c.member_group))
			FROM scim_user u ORDER BY lower(u.user_name) LIMIT $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u SCIMUser
			if err := rows.Scan(&u.ID, &u.UserName, &u.Email, &u.Active, &u.Member); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// scimRole is a person's role when the tenant's directory is managed by
// SCIM: "" when it is not, ErrNotFound when the directory has no active
// user with this e-mail address.
func scimRole(ctx context.Context, tx *sql.Tx, email string) (string, error) {
	var group string
	err := tx.QueryRowContext(ctx, `SELECT member_group FROM scim_config`).Scan(&group)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var member bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM scim_group g WHERE u.id = ANY (g.members) AND lower(g.display_name) = lower($2))
		FROM scim_user u WHERE u.active AND (lower(u.user_name) = lower($1) OR lower(u.email) = lower($1)) LIMIT 1`, email, group).Scan(&member)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if member {
		return "member", nil
	}
	return "viewer", nil
}

// SCIMBackend is the SCIM endpoint's storage: scim.Backend over
// PostgreSQL, one transaction per request under the tenant's row-level
// security.
type SCIMBackend struct {
	DB  *DB
	Now func() time.Time
}

func (b SCIMBackend) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b SCIMBackend) Tenant(ctx context.Context, h [32]byte) (string, error) {
	var t sql.NullString
	err := b.DB.SQL.QueryRowContext(ctx, `SELECT scim_token_tenant($1)::text`, h[:]).Scan(&t)
	if err != nil {
		return "", err
	}
	if !t.Valid {
		return "", scim.ErrUnauthorized
	}
	return t.String, nil
}

func (b SCIMBackend) Tx(ctx context.Context, tenant string, fn func(scim.Directory) error) error {
	return b.DB.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return fn(&scimDir{ctx: ctx, tx: tx, tenant: tenant, now: b.now()})
	})
}

type scimDir struct {
	ctx    context.Context
	tx     *sql.Tx
	tenant string
	now    time.Time
}

const scimCols = `id, user_name, COALESCE(external_id, ''), COALESCE(email, ''), active, version`

func scanSCIM(row interface{ Scan(...any) error }) (scim.User, error) {
	var u scim.User
	err := row.Scan(&u.ID, &u.UserName, &u.ExternalID, &u.Email, &u.Active, &u.Version)
	return u, err
}

func (s *scimDir) Users(attr, value string, offset, limit int) ([]scim.User, int, error) {
	where, args := "", []any{}
	switch attr {
	case "userName":
		where, args = ` WHERE lower(user_name) = lower($1)`, []any{value}
	case "externalId":
		where, args = ` WHERE external_id = $1`, []any{value}
	}
	var total int
	if err := s.tx.QueryRowContext(s.ctx, `SELECT count(*) FROM scim_user`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	n := len(args)
	rows, err := s.tx.QueryContext(s.ctx, fmt.Sprintf(`SELECT %s FROM scim_user%s ORDER BY id OFFSET $%d LIMIT $%d`, scimCols, where, n+1, n+2), append(args, offset, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []scim.User
	for rows.Next() {
		u, err := scanSCIM(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

func (s *scimDir) User(id string) (*scim.User, error) {
	u, err := scanSCIM(s.tx.QueryRowContext(s.ctx, `SELECT `+scimCols+` FROM scim_user WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func uniqueName(err error) error {
	if err != nil && strings.Contains(err.Error(), "scim_user_name") {
		return scim.ErrConflict
	}
	return err
}

func (s *scimDir) CreateUser(u scim.User) error {
	_, err := s.tx.ExecContext(s.ctx, `INSERT INTO scim_user (tenant_id, id, user_name, external_id, email, active, version, updated_at)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), $6, $7, $8)`, s.tenant, u.ID, u.UserName, u.ExternalID, u.Email, u.Active, u.Version, s.now)
	return uniqueName(err)
}

func (s *scimDir) UpdateUser(u scim.User) error {
	_, err := s.tx.ExecContext(s.ctx, `UPDATE scim_user SET user_name = $2, external_id = NULLIF($3, ''), email = NULLIF($4, ''), active = $5, version = $6, updated_at = $7
		WHERE id = $1`, u.ID, u.UserName, u.ExternalID, u.Email, u.Active, u.Version, s.now)
	return uniqueName(err)
}

func (s *scimDir) DeleteUser(id string) error {
	if _, err := s.tx.ExecContext(s.ctx, `UPDATE scim_group SET members = array_remove(members, $1) WHERE $1 = ANY (members)`, id); err != nil {
		return err
	}
	_, err := s.tx.ExecContext(s.ctx, `DELETE FROM scim_user WHERE id = $1`, id)
	return err
}

func scanGroup(row interface{ Scan(...any) error }) (scim.Group, error) {
	var g scim.Group
	var members string
	err := row.Scan(&g.ID, &g.DisplayName, &members)
	g.Members = map[string]bool{}
	for _, m := range strings.Split(members, ",") {
		if m != "" {
			g.Members[m] = true
		}
	}
	return g, err
}

func (s *scimDir) Groups(name string) ([]scim.Group, error) {
	rows, err := s.tx.QueryContext(s.ctx, `SELECT id, display_name, array_to_string(members, ',') FROM scim_group WHERE $1 = '' OR display_name = $1 ORDER BY id`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []scim.Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *scimDir) Group(id string) (*scim.Group, error) {
	g, err := scanGroup(s.tx.QueryRowContext(s.ctx, `SELECT id, display_name, array_to_string(members, ',') FROM scim_group WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func members(g scim.Group) string {
	var ids []string
	for id := range g.Members {
		if !strings.Contains(id, ",") {
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ",")
}

func (s *scimDir) CreateGroup(g scim.Group) error {
	_, err := s.tx.ExecContext(s.ctx, `INSERT INTO scim_group (tenant_id, id, display_name, members) VALUES ($1, $2, $3, string_to_array(NULLIF($4, ''), ','))`,
		s.tenant, g.ID, g.DisplayName, members(g))
	if err == nil {
		err = s.groupAudit(g)
	}
	return err
}

func (s *scimDir) UpdateGroup(g scim.Group) error {
	_, err := s.tx.ExecContext(s.ctx, `UPDATE scim_group SET display_name = $2, members = COALESCE(string_to_array(NULLIF($3, ''), ','), '{}') WHERE id = $1`,
		g.ID, g.DisplayName, members(g))
	if err == nil {
		err = s.groupAudit(g)
	}
	return err
}

func (s *scimDir) DeleteGroup(id string) error {
	_, err := s.tx.ExecContext(s.ctx, `DELETE FROM scim_group WHERE id = $1`, id)
	return err
}

// groupAudit records a change to the member group as a role change.
func (s *scimDir) groupAudit(g scim.Group) error {
	var group string
	if err := s.tx.QueryRowContext(s.ctx, `SELECT member_group FROM scim_config`).Scan(&group); err != nil || !strings.EqualFold(group, g.DisplayName) {
		return nil
	}
	_, err := appendAudit(s.ctx, s.tx, s.tenant, s.now, auditlog.Event{Actor: Actor("scim"), Action: "member.role_changed", Target: g.DisplayName,
		Details: map[string]any{"members": len(g.Members)}})
	return err
}

// Deactivated ends a person's access in the same transaction: their API
// tokens are revoked here, and their sign-in through the identity
// provider stops on its next request, because the role is read from the
// directory every time (DB.SSORole).
func (s *scimDir) Deactivated(u scim.User) error {
	res, err := s.tx.ExecContext(s.ctx, `UPDATE api_token SET revoked_at = $1 WHERE revoked_at IS NULL
		AND (lower(created_by) = lower($2) OR lower(created_by) = lower(NULLIF($3, '')))`, s.now, u.UserName, u.Email)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	_, err = appendAudit(s.ctx, s.tx, s.tenant, s.now, auditlog.Event{Actor: Actor("scim"), Action: "auth.session_ended", Target: u.UserName,
		Details: map[string]any{"api_tokens_revoked": n}})
	return err
}

func (s *scimDir) Audit(action string, u scim.User) error {
	_, err := appendAudit(s.ctx, s.tx, s.tenant, s.now, auditlog.Event{Actor: Actor("scim"), Action: action, Target: u.UserName,
		Details: map[string]any{"id": u.ID, "active": u.Active}})
	return err
}

// --- Customer-managed keys (S6.7) ------------------------------------------

type CMK struct {
	KeyARN, State, ChangedBy string
	ChangedAt                time.Time
}

func (d *DB) CMK(ctx context.Context, tenant string) (CMK, error) {
	var c CMK
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT key_arn, state, changed_by, changed_at FROM cmk_key`).Scan(&c.KeyARN, &c.State, &c.ChangedBy, &c.ChangedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return c, err
}

// SetCMK records the tenant's key (a key ARN; the database refuses an
// alias), with a cmk.key_configured event.
func (d *DB) SetCMK(ctx context.Context, tenant, keyARN, by string, now time.Time) error {
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var old sql.NullString
		tx.QueryRowContext(ctx, `SELECT key_arn FROM cmk_key`).Scan(&old)
		if _, err := tx.ExecContext(ctx, `INSERT INTO cmk_key (tenant_id, key_arn, state, changed_by, changed_at) VALUES ($1, $2, 'ok', $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET key_arn = EXCLUDED.key_arn, state = 'ok', changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at`,
			tenant, keyARN, by, now); err != nil {
			return err
		}
		var det map[string]any
		if old.String != "" && old.String != keyARN {
			det = map[string]any{"previous": old.String}
		}
		_, err := appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor(by), Action: "cmk.key_configured", Target: keyARN, Details: det})
		return err
	})
}

// SetCMKState records that the key became unavailable or came back, once
// per change, with its audit event; it reports whether the state changed.
func (d *DB) SetCMKState(ctx context.Context, tenant, state string, now time.Time) (bool, error) {
	changed := false
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var arn string
		err := tx.QueryRowContext(ctx, `UPDATE cmk_key SET state = $1, changed_at = $2 WHERE state <> $1 RETURNING key_arn`, state, now).Scan(&arn)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		changed = true
		action := "cmk.key_restored"
		if state == "unavailable" {
			action = "cmk.key_unavailable"
		}
		_, err = appendAudit(ctx, tx, tenant, now, auditlog.Event{Actor: Actor("system"), Action: action, Target: arn})
		return err
	})
	return changed, err
}

// ChangeIDs lists a tenant's changes (for rewrapping their objects).
func (d *DB) ChangeIDs(ctx context.Context, tenant string) ([]string, error) {
	var out []string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id::text FROM change ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}
