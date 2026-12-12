// Package auditlog is the tenant-facing audit log (S6.6): who signed in,
// who changed a setting, what the identity provider provisioned, when the
// product's own staff looked at the tenant's data, and every key event of
// customer-managed encryption. It is an evidence chain (Stage 4) of its own
// per tenant, so a customer can prove that no entry was removed or edited,
// served through a paginated API and exported in batches encrypted to the
// customer's post-quantum public key, which only the customer can open.
package auditlog

import (
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/evidence"
)

type Actor struct {
	Kind string `json:"kind"` // user, scim, system, support
	ID   string `json:"id"`
}

type Event struct {
	Actor   Actor          `json:"actor"`
	Action  string         `json:"action"`
	Target  string         `json:"target,omitempty"`
	IP      string         `json:"ip,omitempty"`
	Details map[string]any `json:"details,omitempty"`
}

// Actions is the closed list; an unknown action is a bug, not a new kind.
var Actions = map[string]bool{
	"auth.signin": true, "auth.signin_failed": true, "auth.session_ended": true,
	"sso.connection_changed": true, "sso.enforcement_changed": true,
	"scim.user_created": true, "scim.user_deactivated": true, "scim.user_reactivated": true, "scim.user_deleted": true,
	"member.role_changed": true, "connection.added": true, "connection.removed": true,
	"change.opened": true, "change.closed": true, "settings.changed": true,
	"cmk.key_configured": true, "cmk.key_unavailable": true, "cmk.key_restored": true,
	"export.created": true, "support.access": true,
}

// Log is one tenant's audit chain.
type Log struct{ chain evidence.Chain }

func New(tenant string) *Log { return &Log{evidence.Chain{Tenant: tenant}} }

// Check refuses an event the log does not take: an action off the closed
// list, or no actor.
func Check(e Event) error {
	if !Actions[e.Action] {
		return fmt.Errorf("auditlog: unknown action %q", e.Action)
	}
	if e.Actor.Kind == "" || e.Actor.ID == "" {
		return errors.New("auditlog: every event has an actor")
	}
	return nil
}

// Kind is the chain record kind of an event.
func Kind(e Event) string { return "audit." + e.Action }

func (l *Log) Record(at time.Time, e Event) error {
	if err := Check(e); err != nil {
		return err
	}
	_, err := l.chain.Append(Kind(e), at, e)
	return err
}

// Line builds the canonical record of event seq of a tenant's chain, after
// prev, and its hash: the same bytes Record appends, for a writer that
// keeps the chain in PostgreSQL (audit_event).
func Line(tenant string, seq int, prev [32]byte, at time.Time, e Event) ([]byte, [32]byte, error) {
	if err := Check(e); err != nil {
		return nil, [32]byte{}, err
	}
	cb, err := evidence.CanonicalValue(e)
	if err != nil {
		return nil, [32]byte{}, err
	}
	line, err := evidence.CanonicalValue(evidence.ChainRecord{Seq: seq, Tenant: tenant, Kind: Kind(e), At: at.UTC(), Prev: hex.EncodeToString(prev[:]), Body: cb})
	if err != nil {
		return nil, [32]byte{}, err
	}
	return line, evidence.Seal(prev, line), nil
}

func (l *Log) Len() int { return len(l.chain.Lines) }

// Page returns up to limit events after the cursor ("" for the start) and
// the cursor for the next page ("" at the end). Cursors are positions, so a
// page is stable while new events are appended.
func (l *Log) Page(cursor string, limit int) ([]json.RawMessage, string, error) {
	start := 0
	if cursor != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(cursor, "v1."))
		if err != nil || !strings.HasPrefix(cursor, "v1.") || n < 0 || n > len(l.chain.Lines) {
			return nil, "", errors.New("auditlog: bad cursor")
		}
		start = n
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	end := min(start+limit, len(l.chain.Lines))
	out := make([]json.RawMessage, 0, end-start)
	for _, b := range l.chain.Lines[start:end] {
		out = append(out, json.RawMessage(b))
	}
	next := ""
	if end < len(l.chain.Lines) {
		next = "v1." + strconv.Itoa(end)
	}
	return out, next, nil
}

// Manifest describes one encrypted export batch.
type Manifest struct {
	Tenant      string `json:"tenant"`
	From        int    `json:"from"` // first sequence number, 1-based
	To          int    `json:"to"`
	PrevHash    string `json:"prev_hash"` // chain hash before From
	HeadHash    string `json:"head_hash"` // chain hash at To
	Suite       string `json:"suite"`
	Info        string `json:"info"`
	PlainSHA256 string `json:"plain_sha256"`
}

func info(tenant string, from, to int) string {
	return fmt.Sprintf("autopilot audit export v1|%s|%d|%d", tenant, from, to)
}

// Export encrypts events From..To (JSON lines) to the customer's
// MLKEM768-X25519 public key. The info string binds the ciphertext to the
// tenant and the range, so a batch cannot be passed off as another.
func (l *Log) Export(from, to int, recipient []byte) ([]byte, Manifest, error) {
	if from < 1 || to < from || to > len(l.chain.Lines) {
		return nil, Manifest{}, errors.New("auditlog: bad range")
	}
	var prev [32]byte
	if from > 1 {
		prev = l.chain.Hashes[from-2]
	}
	return ExportBatch(l.chain.Tenant, from, prev, l.chain.Lines[from-1:to], recipient)
}

// Suite is what an export batch is sealed with.
const Suite = "MLKEM768-X25519, HKDF-SHA256, AES-256-GCM"

// ExportBatch seals a run of a tenant's lines, the first being number
// from and prev the hash before it, with HPKE from Go's standard library
// (crypto/hpke; internal/pqhpke is the implementation it is tested
// against). It checks the run links before sealing anything.
func ExportBatch(tenant string, from int, prev [32]byte, lines [][]byte, recipient []byte) ([]byte, Manifest, error) {
	if from < 1 || len(lines) == 0 {
		return nil, Manifest{}, errors.New("auditlog: bad range")
	}
	to := from + len(lines) - 1
	m := Manifest{Tenant: tenant, From: from, To: to, PrevHash: hex.EncodeToString(prev[:]), Suite: Suite, Info: info(tenant, from, to)}
	h := prev
	var plain []byte
	for _, b := range lines {
		plain = append(append(plain, b...), '\n')
		h = evidence.Seal(h, b)
	}
	m.HeadHash = hex.EncodeToString(h[:])
	if err := VerifyLines(m, lines); err != nil {
		return nil, Manifest{}, err
	}
	pk, err := hpke.MLKEM768X25519().NewPublicKey(recipient)
	if err != nil {
		return nil, Manifest{}, fmt.Errorf("auditlog: recipient: %w", err)
	}
	blob, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(m.Info), plain)
	if err != nil {
		return nil, Manifest{}, err
	}
	sum := sha256.Sum256(plain)
	m.PlainSHA256 = hex.EncodeToString(sum[:])
	return blob, m, nil
}

// Open decrypts a batch with the customer's 32-byte X-Wing seed and checks
// it against its manifest: what the customer's own script does.
func Open(seed []byte, m Manifest, blob []byte) ([][]byte, error) {
	k, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	plain, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(m.Info), blob)
	if err != nil {
		return nil, errors.New("auditlog: batch does not decrypt")
	}
	if sum := sha256.Sum256(plain); hex.EncodeToString(sum[:]) != m.PlainSHA256 {
		return nil, errors.New("auditlog: plaintext hash")
	}
	if m.Info != info(m.Tenant, m.From, m.To) {
		return nil, errors.New("auditlog: manifest info does not name its tenant and range")
	}
	var lines [][]byte
	for _, l := range strings.SplitAfter(string(plain), "\n") {
		if l != "" {
			lines = append(lines, []byte(strings.TrimSuffix(l, "\n")))
		}
	}
	return lines, VerifyLines(m, lines)
}

// VerifyLines rechecks a run of exported lines against the manifest: each
// line links to the one before, sequence numbers have no gaps, and the run
// ends on the head hash.
func VerifyLines(m Manifest, lines [][]byte) error {
	prevB, err := hex.DecodeString(m.PrevHash)
	if err != nil || len(prevB) != 32 {
		return errors.New("auditlog: manifest prev_hash")
	}
	var prev [32]byte
	copy(prev[:], prevB)
	for i, line := range lines {
		var rec struct {
			Seq  int    `json:"seq"`
			Prev string `json:"prev"`
		}
		if json.Unmarshal(line, &rec) != nil || rec.Seq != m.From+i || rec.Prev != hex.EncodeToString(prev[:]) {
			return fmt.Errorf("auditlog: line %d does not link (seq %d)", i+1, rec.Seq)
		}
		prev = evidence.Seal(prev, line)
	}
	if hex.EncodeToString(prev[:]) != m.HeadHash || len(lines) != m.To-m.From+1 {
		return errors.New("auditlog: run does not end on the head hash")
	}
	return nil
}
