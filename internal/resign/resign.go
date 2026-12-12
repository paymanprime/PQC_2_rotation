// Package resign re-signs a customer's releases (S5.9): it wraps the
// artifact digests in an in-toto Statement, signs it in a DSSE envelope
// with a classical key and an ML-DSA key, and checks the envelope against
// the verifiers the customer's consumers actually run (the verifier
// matrix) before the change that switches signing is proposed.
//
// DSSE signs PAE(payloadType, payload); an envelope may carry several
// signatures, and a verifier counts the ones it can check and skips the
// rest. Not every verifier does: some match signatures to keys only by
// keyid and refuse duplicate keyids, others require every signature to
// verify. The matrix exists because of that difference.
package resign

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

const (
	PayloadType = "application/vnd.in-toto+json"
	StatementV1 = "https://in-toto.io/Statement/v1"
	Predicate   = "https://autopilot.example/resign/v1"

	ECDSAP256 = "ecdsa-p256"
	MLDSA65   = "ml-dsa-65"
)

// PAE is DSSE's pre-authentication encoding.
func PAE(payloadType string, body []byte) []byte {
	b := []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(body)) + " ")
	return append(b, body...)
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Statement builds an in-toto Statement v1 over the artifacts' SHA-256
// digests. The predicate records what was re-signed and from which
// original signature, so a consumer can trace the new envelope back.
func Statement(artifacts map[string]string, predicate map[string]any) ([]byte, error) {
	var names []string
	for n, d := range artifacts {
		if b, err := hex.DecodeString(d); err != nil || len(b) != 32 {
			return nil, fmt.Errorf("resign: %s: digest is not SHA-256 hex", n)
		}
		names = append(names, n)
	}
	if len(names) == 0 {
		return nil, errors.New("resign: no artifacts")
	}
	sort.Strings(names)
	var subj []Subject
	for _, n := range names {
		subj = append(subj, Subject{n, map[string]string{"sha256": artifacts[n]}})
	}
	return json.Marshal(map[string]any{"_type": StatementV1, "subject": subj, "predicateType": Predicate, "predicate": predicate})
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signer signs PAE bytes.
type Signer interface {
	KeyID() string
	Alg() string
	Sign(ctx context.Context, pae []byte) ([]byte, error)
}

// ECDSASigner signs with P-256 and SHA-256, DER-encoded (what
// securesystemslib's ecdsa-sha2-nistp256 and cosign expect).
type ECDSASigner struct{ Key *ecdsa.PrivateKey }

func (s ECDSASigner) KeyID() string { return KeyID(&s.Key.PublicKey) }
func (s ECDSASigner) Alg() string   { return ECDSAP256 }
func (s ECDSASigner) Sign(_ context.Context, pae []byte) ([]byte, error) {
	d := sha256.Sum256(pae)
	return ecdsa.SignASN1(rand.Reader, s.Key, d[:])
}

// MessageSigner is a key that signs whole messages (ML-DSA in KMS).
type MessageSigner interface {
	SignMessage(ctx context.Context, msg []byte) ([]byte, error)
}

// MLDSASigner signs with an ML-DSA-65 key held elsewhere; ID is the keyid
// published with the public key.
type MLDSASigner struct {
	ID string
	S  MessageSigner
}

func (s MLDSASigner) KeyID() string { return s.ID }
func (s MLDSASigner) Alg() string   { return MLDSA65 }
func (s MLDSASigner) Sign(ctx context.Context, pae []byte) ([]byte, error) {
	return s.S.SignMessage(ctx, pae)
}

// KeyID is the hex SHA-256 of the public key's SubjectPublicKeyInfo.
func KeyID(pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return SPKIKeyID(der)
}

func SPKIKeyID(spki []byte) string { s := sha256.Sum256(spki); return hex.EncodeToString(s[:]) }

// Sign makes an envelope with one signature per signer. Every signature
// carries a distinct, non-empty keyid: securesystemslib refuses an
// envelope with two signatures under the same keyid, and matches keys to
// signatures only by keyid.
func Sign(ctx context.Context, payload []byte, signers ...Signer) (Envelope, error) {
	env := Envelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(payload)}
	pae := PAE(PayloadType, payload)
	seen := map[string]bool{}
	for _, s := range signers {
		id := s.KeyID()
		if id == "" || seen[id] {
			return env, fmt.Errorf("resign: keyid %q empty or repeated", id)
		}
		seen[id] = true
		sig, err := s.Sign(ctx, pae)
		if err != nil {
			return env, fmt.Errorf("resign: %s signer: %w", s.Alg(), err)
		}
		env.Signatures = append(env.Signatures, Signature{id, base64.StdEncoding.EncodeToString(sig)})
	}
	return env, nil
}

// Verifier checks one signature over PAE bytes.
type Verifier interface {
	Verify(pae, sig []byte) error
}

type ECDSAVerifier struct{ Pub *ecdsa.PublicKey }

func (v ECDSAVerifier) Verify(pae, sig []byte) error {
	d := sha256.Sum256(pae)
	if !ecdsa.VerifyASN1(v.Pub, d[:], sig) {
		return errors.New("ecdsa: bad signature")
	}
	return nil
}

// TrustedKey is a key a consumer trusts, with its algorithm.
type TrustedKey struct {
	KeyID string
	Alg   string
	V     Verifier
}

// Policy is a consumer's rule: which algorithms must each have at least
// one valid signature from a trusted key. Signatures it cannot check are
// skipped, as DSSE intends. The keyid is a hint: it orders the attempts,
// it does not decide which key may verify a signature.
type Policy struct {
	Keys    []TrustedKey
	Require []string
}

// The four phases of a re-signing roll-out.
var (
	PhaseClassical = []string{ECDSAP256}          // today
	PhaseDual      = []string{ECDSAP256}          // both signatures made, classical still the one required
	PhaseBoth      = []string{ECDSAP256, MLDSA65} // after every consumer is upgraded
	PhasePQ        = []string{MLDSA65}            // CNSA 2.0 "exclusive" end state
)

var ErrPolicy = errors.New("resign: envelope does not satisfy policy")

// Verify returns the payload and, per algorithm, the keyid that verified.
func (p Policy) Verify(env Envelope) ([]byte, map[string]string, error) {
	if env.PayloadType != PayloadType {
		return nil, nil, fmt.Errorf("%w: payload type %q", ErrPolicy, env.PayloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: payload not base64", ErrPolicy)
	}
	pae := PAE(env.PayloadType, payload)
	ok := map[string]string{}
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		keys := append([]TrustedKey{}, p.Keys...)
		sort.SliceStable(keys, func(i, j int) bool { return keys[i].KeyID == s.KeyID && keys[j].KeyID != s.KeyID })
		for _, k := range keys {
			if _, done := ok[k.Alg]; done {
				continue
			}
			if k.V.Verify(pae, sig) == nil {
				ok[k.Alg] = k.KeyID
				break
			}
		}
	}
	for _, alg := range p.Require {
		if _, has := ok[alg]; !has {
			return nil, ok, fmt.Errorf("%w: no valid %s signature from a trusted key", ErrPolicy, alg)
		}
	}
	if len(p.Require) == 0 {
		return nil, ok, fmt.Errorf("%w: policy requires nothing", ErrPolicy)
	}
	return payload, ok, nil
}

// Subjects returns the artifact digests a verified payload covers.
func Subjects(payload []byte) (map[string]string, error) {
	var st struct {
		Type    string    `json:"_type"`
		Subject []Subject `json:"subject"`
		PT      string    `json:"predicateType"`
	}
	if err := json.Unmarshal(payload, &st); err != nil || st.Type != StatementV1 || st.PT != Predicate {
		return nil, errors.New("resign: not an autopilot re-signing statement")
	}
	out := map[string]string{}
	for _, s := range st.Subject {
		out[s.Name] = s.Digest["sha256"]
	}
	return out, nil
}
