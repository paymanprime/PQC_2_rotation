package resign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// MLDSAVerifier checks ML-DSA-65 signatures over PAE bytes (pure ML-DSA,
// empty context), as AWS KMS and OpenSSL 3.5 produce them.
type MLDSAVerifier struct{ Pub *mldsa.PublicKey }

func (v MLDSAVerifier) Verify(pae, sig []byte) error { return mldsa.Verify(v.Pub, pae, sig, nil) }

// ParseTrustedKeys reads the PEM public keys a customer's consumers trust:
// ECDSA P-256 and ML-DSA-65. A key's keyid is the hex SHA-256 of its
// SubjectPublicKeyInfo, as Sign publishes it.
func ParseTrustedKeys(data []byte) ([]TrustedKey, error) {
	var out []TrustedKey
	seen := map[string]bool{}
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			break
		}
		if blk.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("resign: a %s block where a PUBLIC KEY was expected", blk.Type)
		}
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("resign: public key: %w", err)
		}
		k := TrustedKey{KeyID: SPKIKeyID(blk.Bytes)}
		switch p := pub.(type) {
		case *ecdsa.PublicKey:
			if p.Curve != elliptic.P256() {
				return nil, errors.New("resign: only P-256 ECDSA keys are supported")
			}
			k.Alg, k.V = ECDSAP256, ECDSAVerifier{p}
		case *mldsa.PublicKey:
			if p.Parameters() != mldsa.MLDSA65() {
				return nil, errors.New("resign: only ML-DSA-65 keys are supported")
			}
			k.Alg, k.V = MLDSA65, MLDSAVerifier{p}
		default:
			return nil, fmt.Errorf("resign: unsupported key type %T", pub)
		}
		if seen[k.KeyID] {
			continue
		}
		seen[k.KeyID] = true
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, errors.New("resign: no public keys")
	}
	return out, nil
}

// ParseEnvelope reads a DSSE envelope as JSON.
func ParseEnvelope(data []byte) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return env, fmt.Errorf("resign: envelope: %w", err)
	}
	if env.PayloadType == "" || env.Payload == "" {
		return env, errors.New("resign: envelope lacks payloadType or payload")
	}
	return env, nil
}

// SigCheck is what the matrix found for one signature in the envelope.
type SigCheck struct {
	KeyID    string `json:"keyid"`
	Alg      string `json:"alg,omitempty"`         // the algorithm of the trusted key that verifies it
	VerifyBy string `json:"verified_by,omitempty"` // that key's id, which may differ from the hint
	Valid    bool   `json:"valid"`
}

// Row is one verifier's verdict.
type Row struct {
	Verifier string `json:"verifier"`
	Accept   bool   `json:"accept"`
	Detail   string `json:"detail,omitempty"`
}

// Matrix is the verifier matrix for one envelope (S5.9).
type Matrix struct {
	Signatures []SigCheck `json:"signatures"`
	Rows       []Row      `json:"rows"`
	// Alert is set when a signature in the envelope verifies under no
	// trusted key: a corrupted or foreign signature that a strict consumer
	// will refuse, whatever the product's own verifier says.
	Alert string `json:"alert,omitempty"`
}

// Check runs the envelope through the verifiers the matrix models: the
// product's own in each phase of a roll-out, a keyid-bound verifier with a
// classical key and threshold one (the behaviour of securesystemslib 1.3.1,
// measured in TestVerifierMatrix), and a strict verifier that requires
// every signature to verify under the key its keyid names.
func Check(env Envelope, keys []TrustedKey) Matrix {
	var m Matrix
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	pae := PAE(env.PayloadType, payload)
	bad := 0
	for _, s := range env.Signatures {
		sc := SigCheck{KeyID: s.KeyID}
		sig, derr := base64.StdEncoding.DecodeString(s.Sig)
		for _, k := range keys {
			if err == nil && derr == nil && k.V.Verify(pae, sig) == nil {
				sc.Valid, sc.Alg, sc.VerifyBy = true, k.Alg, k.KeyID
				break
			}
		}
		if !sc.Valid {
			bad++
		}
		m.Signatures = append(m.Signatures, sc)
	}
	for _, ph := range []struct {
		name string
		req  []string
	}{{"autopilot, classical phase", PhaseClassical}, {"autopilot, dual phase (both made, classical required)", PhaseDual},
		{"autopilot, both required", PhaseBoth}, {"autopilot, ML-DSA only", PhasePQ}} {
		_, _, verr := Policy{Keys: keys, Require: ph.req}.Verify(env)
		r := Row{Verifier: ph.name, Accept: verr == nil}
		if verr != nil {
			r.Detail = verr.Error()
		}
		m.Rows = append(m.Rows, r)
	}
	m.Rows = append(m.Rows, keyidBound(env, pae, err == nil, keys), strictRow(env, pae, err == nil, keys))
	if bad > 0 {
		m.Alert = fmt.Sprintf("%d of %d signatures verify under no trusted key; a consumer that checks every signature will refuse this release", bad, len(env.Signatures))
	}
	return m
}

// keyidBound accepts when a signature whose keyid names a trusted ECDSA key
// verifies under that key; repeated keyids are refused.
func keyidBound(env Envelope, pae []byte, ok bool, keys []TrustedKey) Row {
	r := Row{Verifier: "keyid-bound, classical key, threshold 1 (securesystemslib 1.3.1)"}
	seen := map[string]bool{}
	for _, s := range env.Signatures {
		if seen[s.KeyID] {
			r.Detail = "repeated keyid " + s.KeyID
			return r
		}
		seen[s.KeyID] = true
	}
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		for _, k := range keys {
			if ok && err == nil && k.Alg == ECDSAP256 && k.KeyID == s.KeyID && k.V.Verify(pae, sig) == nil {
				r.Accept = true
				return r
			}
		}
	}
	r.Detail = "no signature under a trusted classical key's keyid verifies"
	return r
}

func strictRow(env Envelope, pae []byte, ok bool, keys []TrustedKey) Row {
	r := Row{Verifier: "strict: every signature must verify under its keyid's key", Accept: ok && len(env.Signatures) > 0}
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		found := false
		for _, k := range keys {
			if ok && err == nil && k.KeyID == s.KeyID && k.V.Verify(pae, sig) == nil {
				found = true
			}
		}
		if !found {
			r.Accept, r.Detail = false, "signature with keyid "+short(s.KeyID)+" does not verify under a trusted key of that id"
			return r
		}
	}
	return r
}

func short(id string) string {
	if id == "" {
		return `""`
	}
	if len(id) > 12 {
		return id[:12] + "…"
	}
	return id
}

// GenericSubjects reads the subjects of any in-toto Statement v1 (name to
// SHA-256), whatever its predicate.
func GenericSubjects(env Envelope) (map[string]string, error) {
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("resign: payload not base64")
	}
	var st struct {
		Type    string    `json:"_type"`
		Subject []Subject `json:"subject"`
	}
	if err := json.Unmarshal(payload, &st); err != nil || (st.Type != StatementV1 && st.Type != "https://in-toto.io/Statement/v0.1") {
		return nil, errors.New("resign: payload is not an in-toto Statement")
	}
	out := map[string]string{}
	for _, s := range st.Subject {
		out[s.Name] = s.Digest["sha256"]
	}
	return out, nil
}
