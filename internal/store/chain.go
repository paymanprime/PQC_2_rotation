package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/evidence"
)

// The evidence chain (S4.4) in PostgreSQL. A record is built and hashed
// here, in Go, and the database checks the link again on insert, so a
// writer with a bug cannot store a broken chain. The services' role may
// insert records and heads but not change or remove them.

// ChainEntry is one stored record.
type ChainEntry struct {
	Seq  int
	Kind string
	Ref  string
	At   time.Time
	Line []byte
	Hash [32]byte
}

// Genesis is the first record of every chain: it lists the digests of the
// evidence bundles written before the chain existed, so that history is
// anchored without being rewritten.
const Genesis = "chain.start"

// AppendEvidence adds one record to a tenant's chain. ref names what the
// record is about ("change/<id>", "rotation/<id>/stage/2"); a record with
// the same ref is written once, so a retried job does not add a second.
// It returns the record's sequence number.
func (d *DB) AppendEvidence(ctx context.Context, tenant, kind, ref string, at time.Time, body any) (int, error) {
	var seq int
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		seq, err = appendEvidence(ctx, tx, tenant, kind, ref, at, body)
		return err
	})
	return seq, err
}

// appendEvidence writes a record inside the caller's transaction, so the
// state change and its evidence commit together or not at all. Two
// writers may both read sequence number n; the primary key lets only one
// insert n + 1, and the other tries again from a savepoint.
func appendEvidence(ctx context.Context, tx *sql.Tx, tenant, kind, ref string, at time.Time, body any) (int, error) {
	if kind == "" || ref == "" {
		return 0, errors.New("evidence: kind and ref are required")
	}
	var seq int
	if err := tx.QueryRowContext(ctx, `SELECT seq FROM evidence_record WHERE ref = $1`, ref).Scan(&seq); err == nil {
		return seq, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	at = at.UTC().Truncate(time.Microsecond) // what timestamptz keeps
	if err := lockChain(ctx, tx, tenant); err != nil {
		return 0, err
	}
	for attempt := 0; ; attempt++ {
		if _, err := tx.ExecContext(ctx, `SAVEPOINT evidence_append`); err != nil {
			return 0, err
		}
		seq, err := insertRecord(ctx, tx, tenant, kind, ref, at, body)
		if err == nil {
			_, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT evidence_append`)
			return seq, err
		}
		if _, rerr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT evidence_append`); rerr != nil {
			return 0, rerr
		}
		if !raced(err) || attempt >= 8 {
			return 0, err
		}
		// Another writer took the number. If it wrote this very record,
		// that is the answer.
		if err := tx.QueryRowContext(ctx, `SELECT seq FROM evidence_record WHERE ref = $1`, ref).Scan(&seq); err == nil {
			return seq, nil
		}
	}
}

// ensureGenesis writes the genesis record if the chain is empty, before
// the caller changes anything the genesis record lists.
func ensureGenesis(ctx context.Context, tx *sql.Tx, tenant string, at time.Time) error {
	if err := lockChain(ctx, tx, tenant); err != nil {
		return err
	}
	if last, _, err := lastRecord(ctx, tx); err != nil || last > 0 {
		return err
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT evidence_genesis`); err != nil {
		return err
	}
	g, err := genesisBody(ctx, tx, at.UTC().Truncate(time.Microsecond))
	if err == nil {
		_, err = insertLine(ctx, tx, tenant, 1, Genesis, "chain/start", at.UTC().Truncate(time.Microsecond), [32]byte{}, g)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT evidence_genesis`)
		return err
	}
	if _, rerr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT evidence_genesis`); rerr != nil {
		return rerr
	}
	if raced(err) {
		return nil // another writer started the chain
	}
	return err
}

// lockChain serialises a tenant's writers until the transaction ends. An
// advisory lock needs no privilege on the table, so the append-only grants
// stand; appends come last in their transactions, so the lock is held
// briefly and is never taken before a row lock another writer may want.
// The savepoint retry below remains for a writer that does not lock.
func lockChain(ctx context.Context, tx *sql.Tx, tenant string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('evidence:' || $1, 0))`, tenant)
	return err
}

func raced(err error) bool {
	s := err.Error()
	return strings.Contains(s, "evidence_record_pkey") || strings.Contains(s, "evidence_record_tenant_id_ref_key") ||
		strings.Contains(s, "does not follow") || strings.Contains(s, "does not link")
}

func insertRecord(ctx context.Context, tx *sql.Tx, tenant, kind, ref string, at time.Time, body any) (int, error) {
	last, prev, err := lastRecord(ctx, tx)
	if err != nil {
		return 0, err
	}
	if last == 0 && kind != Genesis {
		// The chain starts with the genesis record, in the same transaction.
		g, err := genesisBody(ctx, tx, at)
		if err != nil {
			return 0, err
		}
		if _, err := insertLine(ctx, tx, tenant, 1, Genesis, "chain/start", at, prev, g); err != nil {
			return 0, err
		}
		if last, prev, err = lastRecord(ctx, tx); err != nil {
			return 0, err
		}
	}
	return insertLine(ctx, tx, tenant, last+1, kind, ref, at, prev, body)
}

func lastRecord(ctx context.Context, tx *sql.Tx) (int, [32]byte, error) {
	var seq int
	var h []byte
	var prev [32]byte
	err := tx.QueryRowContext(ctx, `SELECT seq, hash FROM evidence_record ORDER BY seq DESC LIMIT 1`).Scan(&seq, &h)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, prev, nil
	}
	copy(prev[:], h)
	return seq, prev, err
}

func insertLine(ctx context.Context, tx *sql.Tx, tenant string, seq int, kind, ref string, at time.Time, prev [32]byte, body any) (int, error) {
	cb, err := evidence.CanonicalValue(body)
	if err != nil {
		return 0, err
	}
	line, err := evidence.CanonicalValue(evidence.ChainRecord{Seq: seq, Tenant: tenant, Kind: kind, At: at, Prev: hex.EncodeToString(prev[:]), Body: cb})
	if err != nil {
		return 0, err
	}
	h := evidence.Seal(prev, line)
	_, err = tx.ExecContext(ctx, `INSERT INTO evidence_record (tenant_id, seq, kind, ref, at, line, prev, hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		tenant, seq, kind, ref, at, line, prev[:], h[:])
	return seq, err
}

// genesisBody lists every Stage 2 evidence bundle the tenant has, by
// change and digest, oldest first.
func genesisBody(ctx context.Context, tx *sql.Tx, at time.Time) (map[string]any, error) {
	rows, err := tx.QueryContext(ctx, `SELECT change_id::text, digest, created_at, COALESCE(outcome, ''), closed_at FROM evidence ORDER BY created_at, change_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type earlier struct {
		Change   string     `json:"change"`
		Digest   string     `json:"digest"`
		Created  time.Time  `json:"created_at"`
		Outcome  string     `json:"outcome,omitempty"`
		ClosedAt *time.Time `json:"closed_at,omitempty"`
	}
	list := []earlier{}
	for rows.Next() {
		var e earlier
		if err := rows.Scan(&e.Change, &e.Digest, &e.Created, &e.Outcome, &e.ClosedAt); err != nil {
			return nil, err
		}
		e.Created = e.Created.UTC()
		if e.ClosedAt != nil {
			t := e.ClosedAt.UTC()
			e.ClosedAt = &t
		}
		list = append(list, e)
	}
	return map[string]any{"schema": "autopilot.chain-start/1", "started_at": at,
		"note":    "Evidence bundles written before the chain began, by their Stage 1 digests (SHA-256 of the canonical bundle). Their state at the time is anchored here; later closures are records of their own.",
		"earlier": list}, rows.Err()
}

// Chain returns a tenant's records in order, up to and including seq (all
// of them when seq is 0).
func (d *DB) Chain(ctx context.Context, tenant string, upTo int) ([]ChainEntry, error) {
	var out []ChainEntry
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT seq, kind, ref, at, line, hash FROM evidence_record WHERE $1 = 0 OR seq <= $1 ORDER BY seq`, upTo)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e ChainEntry
			var h []byte
			if err := rows.Scan(&e.Seq, &e.Kind, &e.Ref, &e.At, &e.Line, &h); err != nil {
				return err
			}
			copy(e.Hash[:], h)
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// EvidenceByRef returns one record by what it is about.
func (d *DB) EvidenceByRef(ctx context.Context, tenant, ref string) (ChainEntry, error) {
	var e ChainEntry
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var h []byte
		err := tx.QueryRowContext(ctx, `SELECT seq, kind, ref, at, line, hash FROM evidence_record WHERE ref = $1`, ref).
			Scan(&e.Seq, &e.Kind, &e.Ref, &e.At, &e.Line, &h)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		copy(e.Hash[:], h)
		return err
	})
	return e, err
}

// ChainKinds counts a tenant's records by kind, for the board.
func (d *DB) ChainKinds(ctx context.Context, tenant string) (map[string]int, int, error) {
	out, total := map[string]int{}, 0
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT kind, count(*) FROM evidence_record GROUP BY kind`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return err
			}
			out[k] = n
			total += n
		}
		return rows.Err()
	})
	return out, total, err
}

// EvidenceKey is a head-signing public key.
type EvidenceKey struct {
	Fingerprint string
	Alg         string // ECDSA-P384, ML-DSA-65
	KMSKey      string
	PEM         string
}

// PutEvidenceKey records a public key once; the same fingerprint again is
// a no-op.
func (d *DB) PutEvidenceKey(ctx context.Context, k EvidenceKey) error {
	_, err := d.SQL.ExecContext(ctx, `INSERT INTO evidence_key (fingerprint, alg, kms_key, pem) VALUES ($1, $2, $3, $4) ON CONFLICT (fingerprint) DO NOTHING`,
		k.Fingerprint, k.Alg, k.KMSKey, k.PEM)
	return err
}

// EvidenceKeyByFingerprint returns a recorded key.
func (d *DB) EvidenceKeyByFingerprint(ctx context.Context, fp string) (EvidenceKey, error) {
	var k EvidenceKey
	err := d.SQL.QueryRowContext(ctx, `SELECT fingerprint, alg, kms_key, pem FROM evidence_key WHERE fingerprint = $1`, fp).Scan(&k.Fingerprint, &k.Alg, &k.KMSKey, &k.PEM)
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	return k, err
}

// EvidenceKeys lists every recorded key, newest first: the fingerprints
// the trust page publishes.
func (d *DB) EvidenceKeys(ctx context.Context) ([]EvidenceKey, error) {
	rows, err := d.SQL.QueryContext(ctx, `SELECT fingerprint, alg, kms_key, pem FROM evidence_key ORDER BY created_at DESC, alg`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvidenceKey
	for rows.Next() {
		var k EvidenceKey
		if err := rows.Scan(&k.Fingerprint, &k.Alg, &k.KMSKey, &k.PEM); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Head is a stored signed head with the keys that signed it.
type Head struct {
	evidence.SignedHead
	KeyP384, KeyMLDSA string
}

// SaveHead stores a signed head. The head must name the tenant's chain as
// it is: its sequence number and hash are checked against the record.
func (d *DB) SaveHead(ctx context.Context, tenant string, h Head) error {
	hash, err := hex.DecodeString(h.Head.Hash)
	if err != nil || len(hash) != 32 {
		return fmt.Errorf("head hash %q", h.Head.Hash)
	}
	return d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var have []byte
		if err := tx.QueryRowContext(ctx, `SELECT hash FROM evidence_record WHERE seq = $1`, h.Head.Seq).Scan(&have); err != nil {
			return fmt.Errorf("head names record %d: %w", h.Head.Seq, err)
		}
		if hex.EncodeToString(have) != h.Head.Hash {
			return fmt.Errorf("head hash does not match record %d", h.Head.Seq)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO evidence_head (tenant_id, seq, hash, at, sig_p384, sig_mldsa, key_p384, key_mldsa)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (tenant_id, at) DO NOTHING`,
			tenant, h.Head.Seq, hash, h.Head.At, h.ECDSAP384, h.MLDSA65, h.KeyP384, h.KeyMLDSA)
		return err
	})
}

// Heads lists a tenant's signed heads, newest first, at most limit (all
// when 0).
func (d *DB) Heads(ctx context.Context, tenant string, limit int) ([]Head, error) {
	var out []Head
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		q := `SELECT seq, hash, at, sig_p384, sig_mldsa, key_p384, key_mldsa FROM evidence_head ORDER BY at DESC`
		if limit > 0 {
			q += fmt.Sprintf(" LIMIT %d", limit)
		}
		rows, err := tx.QueryContext(ctx, q)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h Head
			var hash []byte
			if err := rows.Scan(&h.Head.Seq, &hash, &h.Head.At, &h.ECDSAP384, &h.MLDSA65, &h.KeyP384, &h.KeyMLDSA); err != nil {
				return err
			}
			h.Head.Schema, h.Head.Tenant, h.Head.Hash, h.Head.At = evidence.HeadSchema, tenant, hex.EncodeToString(hash), h.Head.At.UTC()
			out = append(out, h)
		}
		return rows.Err()
	})
	return out, err
}

// HeadAt returns the head signed at a time.
func (d *DB) HeadAt(ctx context.Context, tenant string, at time.Time) (Head, error) {
	hs, err := d.Heads(ctx, tenant, 0)
	if err != nil {
		return Head{}, err
	}
	for _, h := range hs {
		if h.Head.At.Equal(at) {
			return h, nil
		}
	}
	return Head{}, ErrNotFound
}

// Export is one export written to the evidence bucket.
type Export struct {
	ID          string    `json:"id"`
	HeadAt      time.Time `json:"head_at"`
	Seq         int       `json:"seq"`
	ObjectKey   string    `json:"object_key"`
	Bytes       int64     `json:"bytes"`
	RequestedBy string    `json:"requested_by"`
	CreatedAt   time.Time `json:"created_at"`
}

func (d *DB) AddExport(ctx context.Context, tenant string, e Export) (string, error) {
	var id string
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO evidence_export (tenant_id, head_at, seq, object_key, bytes, requested_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			tenant, e.HeadAt, e.Seq, e.ObjectKey, e.Bytes, e.RequestedBy).Scan(&id)
	})
	return id, err
}

func (d *DB) Exports(ctx context.Context, tenant string) ([]Export, error) {
	var out []Export
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, head_at, seq, object_key, bytes, requested_by, created_at FROM evidence_export ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Export
			if err := rows.Scan(&e.ID, &e.HeadAt, &e.Seq, &e.ObjectKey, &e.Bytes, &e.RequestedBy, &e.CreatedAt); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// TenantsForSigning lists every tenant not deleted, through the crossing
// point (the services' role sees one tenant at a time).
func (d *DB) TenantsForSigning(ctx context.Context) ([]string, error) {
	rows, err := d.SQL.QueryContext(ctx, `SELECT t::text FROM tenants_for_signing() AS t`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// LastEvidence returns a tenant's last sequence number and hash (0 when
// the chain is empty).
func (d *DB) LastEvidence(ctx context.Context, tenant string) (int, [32]byte, error) {
	var seq int
	var h [32]byte
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		seq, h, err = lastRecord(ctx, tx)
		return err
	})
	return seq, h, err
}

// EvidenceWhere lists a tenant's records whose ref starts with a prefix,
// or of a kind, in order.
func (d *DB) EvidenceWhere(ctx context.Context, tenant, refPrefix, kind string) ([]ChainEntry, error) {
	var out []ChainEntry
	err := d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT seq, kind, ref, at, line, hash FROM evidence_record
			WHERE ($1 = '' OR starts_with(ref, $1)) AND ($2 = '' OR kind = $2) ORDER BY seq`, refPrefix, kind)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e ChainEntry
			var h []byte
			if err := rows.Scan(&e.Seq, &e.Kind, &e.Ref, &e.At, &e.Line, &h); err != nil {
				return err
			}
			copy(e.Hash[:], h)
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// AgentChanges counts the planner's changes: all, opened as pull
// requests, and merged.
func (d *DB) AgentChanges(ctx context.Context, tenant string) (total, opened, merged int, err error) {
	err = d.InTenant(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE status IN ('open', 'merged')), count(*) FILTER (WHERE status = 'merged')
			FROM change WHERE starts_with(template, 'agent/')`).Scan(&total, &opened, &merged)
	})
	return
}
