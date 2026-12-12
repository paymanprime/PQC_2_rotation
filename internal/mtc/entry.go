package mtc

// Log entries, cosignatures and full verification of a standalone MTC
// (draft-ietf-plants-merkle-tree-certs-07, Sections 5.3, 6 and 7). Stage 5
// left these out because no CA exposed a log; Let's Encrypt and Cloudflare
// have since announced MTC issuance, so Stage 6 builds them against the
// draft's text and checks them against a real log in S6.4.

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
)

// LogEntry converts a TBSCertificate (DER) into the MTCLogEntry bytes whose
// leaf hash the inclusion proof covers: the serial number and signature
// algorithm are dropped, and the public key is replaced by its algorithm
// and the SHA-256 of the DER SubjectPublicKeyInfo.
func LogEntry(tbsDER []byte) ([]byte, error) {
	var tbs asn1.RawValue
	if rest, err := asn1.Unmarshal(tbsDER, &tbs); err != nil || len(rest) != 0 || tbs.Tag != asn1.TagSequence {
		return nil, errors.New("mtc: TBSCertificate is not a SEQUENCE")
	}
	var elems []asn1.RawValue
	for rest := tbs.Bytes; len(rest) > 0; {
		var e asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &e); err != nil {
			return nil, err
		}
		elems = append(elems, e)
	}
	i := 0
	var out []byte
	if len(elems) > 0 && elems[0].Class == asn1.ClassContextSpecific && elems[0].Tag == 0 {
		out = append(out, elems[0].FullBytes...) // version
		i++
	}
	if len(elems) < i+6 {
		return nil, errors.New("mtc: TBSCertificate too short")
	}
	var alg pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(elems[i+1].FullBytes, &alg); err != nil || !alg.Algorithm.Equal(OID) || len(alg.Parameters.FullBytes) != 0 {
		return nil, errors.New("mtc: signature algorithm is not id-alg-mtcProof with absent parameters")
	}
	issuer, validity, subject, spki := elems[i+2], elems[i+3], elems[i+4], elems[i+5]
	var spkiParts struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki.FullBytes, &spkiParts); err != nil {
		return nil, fmt.Errorf("mtc: subjectPublicKeyInfo: %v", err)
	}
	algDER, _ := asn1.Marshal(spkiParts.Algorithm)
	h := sha256.Sum256(spki.FullBytes)
	hashDER, _ := asn1.Marshal(h[:])
	out = append(out, issuer.FullBytes...)
	out = append(out, validity.FullBytes...)
	out = append(out, subject.FullBytes...)
	out = append(out, algDER...)
	out = append(out, hashDER...)
	for _, e := range elems[i+6:] { // issuerUniqueID, subjectUniqueID, extensions
		out = append(out, e.FullBytes...)
	}
	// MTCLogEntry: no extensions, type tbs_cert_entry(1), then the contents
	// octets of the TBSCertificateLogEntry.
	entry := binary.BigEndian.AppendUint16(nil, 0)
	entry = binary.BigEndian.AppendUint16(entry, 1)
	entry = append(entry, out...)
	if len(entry) > 65535 {
		return nil, errors.New("mtc: entry exceeds 65535 bytes")
	}
	return entry, nil
}

// CosignedSubtree is the message a cosigner signs (timestamp zero for
// certificates).
func CosignedSubtree(cosigner, logID TAID, start, end uint64, subtree Hash) []byte {
	b := []byte("subtree/v1\n\x00")
	name, origin := cosigner.Origin(), logID.Origin()
	b = append(append(b, byte(len(name))), name...)
	b = binary.BigEndian.AppendUint64(b, 0)
	b = append(append(b, byte(len(origin))), origin...)
	b = binary.BigEndian.AppendUint64(b, start)
	b = binary.BigEndian.AppendUint64(b, end)
	return append(b, subtree[:]...)
}

// Cosigner is a trusted cosigner: its ID fixes both key and algorithm.
type Cosigner struct {
	ID     TAID
	Verify func(msg, sig []byte) bool
}

// Trust is what a relying party is configured with for one MTC CA.
type Trust struct {
	CA        TAID
	Cosigners []Cosigner
	Quorum    int               // trusted cosignatures required
	Required  []string          // cosigner IDs (text) that must be among them, e.g. the CA's own
	MinIndex  map[uint64]uint64 // per log: entries below are revoked (minSerial)
	Landmarks map[string]Hash   // trusted subtrees "log/start/end" -> hash: no signatures needed
}

var ErrVerify = errors.New("mtc: certificate does not verify")

// Verify checks a standalone (or landmark-relative) MTC end to end: the
// serial's log and index, the log entry rebuilt from the TBSCertificate,
// the inclusion proof, and either a trusted landmark subtree or a quorum of
// cosignatures over the subtree.
func (t Trust) Verify(der []byte) (Cert, error) {
	c, ok, err := Read(der)
	if err != nil || !ok {
		return c, fmt.Errorf("%w: not an MTC (%v)", ErrVerify, err)
	}
	if c.LogNumber == 0 {
		return c, fmt.Errorf("%w: log number 0", ErrVerify)
	}
	if min, ok := t.MinIndex[c.LogNumber]; ok && c.Index < min {
		return c, fmt.Errorf("%w: entry %d of log %d is revoked", ErrVerify, c.Index, c.LogNumber)
	}
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	asn1.Unmarshal(der, &outer)
	entry, err := LogEntry(outer.TBS.FullBytes)
	if err != nil {
		return c, fmt.Errorf("%w: %v", ErrVerify, err)
	}
	root, err := Evaluate(c.Proof.Start, c.Proof.End, c.Index, LeafHash(entry), c.Proof.InclusionProof)
	if err != nil {
		return c, fmt.Errorf("%w: %v", ErrVerify, err)
	}
	if h, ok := t.Landmarks[fmt.Sprintf("%d/%d/%d", c.LogNumber, c.Proof.Start, c.Proof.End)]; ok {
		if h != root {
			return c, fmt.Errorf("%w: subtree hash differs from the trusted landmark", ErrVerify)
		}
		return c, nil
	}
	logID := t.CA.Child(0, c.LogNumber)
	good := map[string]bool{}
	for _, s := range c.Proof.Signatures {
		for _, k := range t.Cosigners {
			if string(k.ID) == string(s.CosignerID) && k.Verify(CosignedSubtree(k.ID, logID, c.Proof.Start, c.Proof.End, root), s.Signature) {
				good[k.ID.String()] = true
			}
		} // unrecognised cosigners are ignored, as the draft requires
	}
	for _, r := range t.Required {
		if !good[r] {
			return c, fmt.Errorf("%w: no valid cosignature from %s", ErrVerify, r)
		}
	}
	if len(good) < t.Quorum {
		return c, fmt.Errorf("%w: %d trusted cosignatures, %d required", ErrVerify, len(good), t.Quorum)
	}
	return c, nil
}
