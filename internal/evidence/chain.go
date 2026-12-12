package evidence

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"time"
)

// The evidence chain (S4.4). Every closed change, rotation stage and
// canary decision becomes a record in a per-tenant hash chain. A record is
// stored as its RFC 8785 canonical JSON; its hash covers the previous hash
// and those bytes, and the record carries its sequence number and the
// previous hash, so no record can be changed, removed, reordered or
// inserted without breaking every hash after it. A head (the last
// sequence number and hash) is signed daily with ECDSA P-384 and with
// ML-DSA-65, both in KMS, so truncating the chain is detectable too.

// ChainRecord is one entry. Body is the canonical JSON of the evidence itself
// (for a change, the Stage 1 bundle).
type ChainRecord struct {
	Seq    int             `json:"seq"`
	Tenant string          `json:"tenant"`
	Kind   string          `json:"kind"` // change.closed, rotation.stage, canary.decision, playbook.step
	At     time.Time       `json:"at"`
	Prev   string          `json:"prev"`
	Body   json.RawMessage `json:"body"`
}

// Seal is the chain step of the build plan: SHA-256(prev ‖ canonical).
func Seal(prev [32]byte, canonical []byte) [32]byte {
	h := sha256.New()
	h.Write(prev[:])
	h.Write(canonical)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Chain is the writer's state for one tenant.
type Chain struct {
	Tenant string
	Lines  [][]byte // canonical records, in order
	Hashes [][32]byte
}

func (c *Chain) head() [32]byte {
	if len(c.Hashes) == 0 {
		return [32]byte{}
	}
	return c.Hashes[len(c.Hashes)-1]
}

// Append canonicalises body, links it and returns the new hash.
func (c *Chain) Append(kind string, at time.Time, body any) ([32]byte, error) {
	cb, err := CanonicalValue(body)
	if err != nil {
		return [32]byte{}, err
	}
	prev := c.head()
	line, err := CanonicalValue(ChainRecord{Seq: len(c.Lines) + 1, Tenant: c.Tenant, Kind: kind, At: at.UTC(), Prev: hex.EncodeToString(prev[:]), Body: cb})
	if err != nil {
		return [32]byte{}, err
	}
	h := Seal(prev, line)
	c.Lines = append(c.Lines, line)
	c.Hashes = append(c.Hashes, h)
	return h, nil
}

// HeadSchema names the head format.
const HeadSchema = "autopilot.evidence-head/1"

// Head is what is signed.
type Head struct {
	Schema string    `json:"schema"`
	Tenant string    `json:"tenant"`
	Seq    int       `json:"seq"`
	Hash   string    `json:"hash"`
	At     time.Time `json:"at"`
}

func (c *Chain) Head(at time.Time) Head {
	h := c.head()
	return Head{Schema: HeadSchema, Tenant: c.Tenant, Seq: len(c.Lines), Hash: hex.EncodeToString(h[:]), At: at.UTC()}
}

// SignedHead carries both signatures over the head's canonical bytes.
type SignedHead struct {
	Head      Head   `json:"head"`
	ECDSAP384 []byte `json:"ecdsa_p384"` // ASN.1 DER over SHA-384 of the canonical head
	MLDSA65   []byte `json:"ml_dsa_65"`  // pure ML-DSA-65 over the canonical head (KMS ML_DSA_SHAKE_256, RAW)
}

// VerifyError says where a chain stopped being valid.
type VerifyError struct {
	Index  int // 1-based record, or 0 for the head
	Reason string
}

func (e *VerifyError) Error() string {
	if e.Index == 0 {
		return "head: " + e.Reason
	}
	return fmt.Sprintf("record %d: %s", e.Index, e.Reason)
}

// Verify checks every link, every record's canonical form, the head's
// hash and count, the P-384 signature and, when its key is given, the
// ML-DSA-65 signature (Go 1.27's crypto/mldsa; the exported verify.py
// checks it with Python's cryptography, an independent implementation).
func Verify(lines [][]byte, sh SignedHead, p384 *ecdsa.PublicKey, ml *mldsa.PublicKey) error {
	var prev [32]byte
	for i, l := range lines {
		canon, err := Canonical(l)
		if err != nil || !bytes.Equal(canon, l) {
			return &VerifyError{i + 1, "not in canonical form"}
		}
		var r ChainRecord
		if err := json.Unmarshal(l, &r); err != nil {
			return &VerifyError{i + 1, err.Error()}
		}
		if r.Seq != i+1 {
			return &VerifyError{i + 1, fmt.Sprintf("sequence number %d", r.Seq)}
		}
		if r.Prev != hex.EncodeToString(prev[:]) {
			return &VerifyError{i + 1, "does not link to the record before it"}
		}
		prev = Seal(prev, l)
	}
	if sh.Head.Seq != len(lines) {
		return &VerifyError{0, fmt.Sprintf("signed for %d records, %d present", sh.Head.Seq, len(lines))}
	}
	if sh.Head.Hash != hex.EncodeToString(prev[:]) {
		return &VerifyError{0, "hash does not match the last record"}
	}
	hb, _ := CanonicalValue(sh.Head)
	d := sha512_384(hb)
	if !ecdsa.VerifyASN1(p384, d, sh.ECDSAP384) {
		return &VerifyError{0, "ECDSA P-384 signature does not verify"}
	}
	if ml != nil {
		if ml.Parameters() != mldsa.MLDSA65() {
			return &VerifyError{0, "the ML-DSA key is not ML-DSA-65"}
		}
		if mldsa.Verify(ml, hb, sh.MLDSA65, nil) != nil {
			return &VerifyError{0, "ML-DSA-65 signature does not verify"}
		}
	}
	return nil
}

// VerifyHeadSignatures checks a signed head's two signatures alone: what
// the signer does before storing a head, so a misconfigured key is caught
// on the day, not by an auditor.
func VerifyHeadSignatures(sh SignedHead, p384 *ecdsa.PublicKey, ml *mldsa.PublicKey) error {
	hb, err := CanonicalValue(sh.Head)
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(p384, sha512_384(hb), sh.ECDSAP384) {
		return &VerifyError{0, "ECDSA P-384 signature does not verify"}
	}
	if ml.Parameters() != mldsa.MLDSA65() || mldsa.Verify(ml, hb, sh.MLDSA65, nil) != nil {
		return &VerifyError{0, "ML-DSA-65 signature does not verify"}
	}
	return nil
}

// PublicKeys reads the two head-signing keys from PEM (SubjectPublicKeyInfo),
// as an export carries them.
func PublicKeys(p384PEM, mldsaPEM []byte) (*ecdsa.PublicKey, *mldsa.PublicKey, error) {
	parse := func(b []byte) (any, error) {
		blk, _ := pem.Decode(b)
		if blk == nil || blk.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("not a PEM public key")
		}
		return x509.ParsePKIXPublicKey(blk.Bytes)
	}
	a, err := parse(p384PEM)
	if err != nil {
		return nil, nil, err
	}
	ec, ok := a.(*ecdsa.PublicKey)
	if !ok || ec.Curve.Params().Name != "P-384" {
		return nil, nil, fmt.Errorf("the first key is not ECDSA P-384")
	}
	b, err := parse(mldsaPEM)
	if err != nil {
		return nil, nil, err
	}
	ml, ok := b.(*mldsa.PublicKey)
	if !ok || ml.Parameters() != mldsa.MLDSA65() {
		return nil, nil, fmt.Errorf("the second key is not ML-DSA-65")
	}
	return ec, ml, nil
}

// KeyFingerprint is the SHA-256 of a PEM public key's SubjectPublicKeyInfo,
// in hex: what verify.py prints and the trust page publishes.
func KeyFingerprint(pemBytes []byte) string {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return ""
	}
	h := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(h[:])
}

// PublicPEM encodes a public key as PEM SubjectPublicKeyInfo.
func PublicPEM(pub any) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}
