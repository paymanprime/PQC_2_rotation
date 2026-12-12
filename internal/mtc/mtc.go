// Package mtc reads Merkle Tree Certificates (S5.8), following
// draft-ietf-plants-merkle-tree-certs-07 (October 2026). An MTC is an X.509
// certificate whose signature algorithm is id-alg-mtcProof and whose
// signature value is an MTCProof: the bounds of a subtree of the CA's
// issuance log, an inclusion proof for the certificate's entry, and
// cosignatures over the subtree. Trees hash as in RFC 9162 (leaf
// HASH(0x00 || entry), node HASH(0x01 || left || right), SHA-256).
//
// What is implemented: recognising MTCs in an inventory, parsing the proof,
// checking subtree validity, and evaluating the inclusion proof to the
// subtree hash it implies. What is not: how a log entry is encoded from the
// TBSCertificate, and the cosignature format; both are checked against a
// real CA's log before the product relies on them.
package mtc

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"sort"
)

// OID is id-alg-mtcProof.
var OID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}

type Hash = [32]byte

func LeafHash(entry []byte) Hash {
	return sha256.Sum256(append([]byte{0}, entry...))
}

func node(l, r Hash) Hash {
	b := make([]byte, 0, 65)
	b = append(b, 1)
	b = append(append(b, l[:]...), r[:]...)
	return sha256.Sum256(b)
}

// MTH is the RFC 9162 Merkle Tree Hash of the leaf hashes.
func MTH(leaves []Hash) Hash {
	switch n := len(leaves); n {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	default:
		k := 1 << (bits.Len(uint(n-1)) - 1) // largest power of two below n
		return node(MTH(leaves[:k]), MTH(leaves[k:]))
	}
}

func bitCeil(n uint64) uint64 {
	if n <= 1 {
		return 1
	}
	return 1 << bits.Len64(n-1)
}

// ValidSubtree: [start, end) inside a tree of size n, and start a multiple
// of BIT_CEIL(end - start). Empty intervals and [0, x) are always valid.
func ValidSubtree(start, end, n uint64) bool {
	if start > end || end > n {
		return false
	}
	if start == end || start == 0 {
		return true
	}
	return start%bitCeil(end-start) == 0
}

// InclusionProof is the RFC 9162 path for leaf index within [start, end)
// (the CA's side; tests use it to check the evaluation).
func InclusionProof(leaves []Hash, start, end, index uint64) [][32]byte {
	var path func(m uint64, d []Hash) []Hash
	path = func(m uint64, d []Hash) []Hash {
		n := uint64(len(d))
		if n <= 1 {
			return nil
		}
		k := uint64(1) << (bits.Len64(n-1) - 1)
		if m < k {
			return append(path(m, d[:k]), MTH(d[k:]))
		}
		return append(path(m-k, d[k:]), MTH(d[:k]))
	}
	return path(index-start, leaves[start:end])
}

var ErrProof = errors.New("mtc: inclusion proof does not verify")

// Evaluate runs the draft's subtree inclusion evaluation and returns the
// subtree hash the proof implies; the caller compares it with a hash it
// trusts (cosigned, or a landmark it holds).
func Evaluate(start, end, index uint64, entry Hash, proof []Hash) (Hash, error) {
	if !ValidSubtree(start, end, end) || index < start || index >= end {
		return Hash{}, fmt.Errorf("%w: index %d outside subtree [%d, %d) or subtree invalid", ErrProof, index, start, end)
	}
	fn, sn := index-start, end-start-1
	r := entry
	for _, p := range proof {
		if sn == 0 {
			return Hash{}, fmt.Errorf("%w: proof too long", ErrProof)
		}
		if fn&1 == 1 || fn == sn {
			r = node(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = node(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return Hash{}, fmt.Errorf("%w: proof too short", ErrProof)
	}
	return r, nil
}

// Cosignature is one cosigner's signature over the subtree.
type Cosignature struct {
	CosignerID []byte
	Signature  []byte
}

// Proof is the MTCProof carried in the signature value.
type Proof struct {
	Extensions     []byte
	Start, End     uint64
	InclusionProof []Hash
	Signatures     []Cosignature
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil || n > len(r.b) {
		r.err = errors.New("mtc: truncated proof")
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) uint(n int) uint64 {
	var v uint64
	for _, c := range r.take(n) {
		v = v<<8 | uint64(c)
	}
	return v
}

func (r *reader) vec(lenBytes int) []byte { return r.take(int(r.uint(lenBytes))) }

// cosignerLess is the draft's order: shorter IDs first, then lexicographic.
func cosignerLess(a, b []byte) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return string(a) < string(b)
}

// ParseProof decodes an MTCProof: extensions<0..2^16-1>, start and end
// (uint48), inclusion_proof<0..2^16-1>, signatures<0..2^24-1> of
// Cosignature{cosigner_id<1..2^8-1>, signature<0..2^16-1>}. Cosigner IDs
// must be unique and sorted.
func ParseProof(b []byte) (Proof, error) {
	r := &reader{b: b}
	var p Proof
	p.Extensions = r.vec(2)
	p.Start, p.End = r.uint(6), r.uint(6)
	ip := r.vec(2)
	sigs := &reader{b: r.vec(3)}
	if r.err == nil && len(r.b) != 0 {
		return p, errors.New("mtc: trailing bytes")
	}
	if r.err != nil {
		return p, r.err
	}
	if len(ip)%32 != 0 {
		return p, errors.New("mtc: inclusion proof is not a whole number of hashes")
	}
	for i := 0; i < len(ip); i += 32 {
		p.InclusionProof = append(p.InclusionProof, Hash(ip[i:i+32]))
	}
	for len(sigs.b) > 0 && sigs.err == nil {
		id := sigs.vec(1)
		sig := sigs.vec(2)
		if sigs.err == nil && len(id) == 0 {
			return p, errors.New("mtc: empty cosigner id")
		}
		if n := len(p.Signatures); n > 0 && !cosignerLess(p.Signatures[n-1].CosignerID, id) {
			return p, errors.New("mtc: cosignatures not unique and sorted")
		}
		p.Signatures = append(p.Signatures, Cosignature{id, sig})
	}
	if sigs.err != nil {
		return p, sigs.err
	}
	if p.Start > p.End {
		return p, errors.New("mtc: start after end")
	}
	return p, nil
}

// Marshal encodes a proof (for tests and fixtures).
func (p Proof) Marshal() []byte {
	u := func(v uint64, n int) []byte {
		b := make([]byte, n)
		for i := n - 1; i >= 0; i-- {
			b[i] = byte(v)
			v >>= 8
		}
		return b
	}
	var out []byte
	out = append(append(out, u(uint64(len(p.Extensions)), 2)...), p.Extensions...)
	out = append(append(out, u(p.Start, 6)...), u(p.End, 6)...)
	var ip []byte
	for _, h := range p.InclusionProof {
		ip = append(ip, h[:]...)
	}
	out = append(append(out, u(uint64(len(ip)), 2)...), ip...)
	sigs := append([]Cosignature{}, p.Signatures...)
	sort.Slice(sigs, func(i, j int) bool { return cosignerLess(sigs[i].CosignerID, sigs[j].CosignerID) })
	var sb []byte
	for _, s := range sigs {
		sb = append(append(sb, u(uint64(len(s.CosignerID)), 1)...), s.CosignerID...)
		sb = append(append(sb, u(uint64(len(s.Signature)), 2)...), s.Signature...)
	}
	return append(append(out, u(uint64(len(sb)), 3)...), sb...)
}

// Cert is what the inventory needs from an MTC.
type Cert struct {
	LogNumber, Index uint64
	Proof            Proof
}

// Read returns the MTC fields of a DER certificate, or ok=false if it is
// not an MTC.
func Read(der []byte) (Cert, bool, error) {
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return Cert{}, false, err
	}
	if !outer.Alg.Algorithm.Equal(OID) {
		return Cert{}, false, nil
	}
	var tbs struct {
		Raw     asn1.RawContent
		Version int `asn1:"optional,explicit,default:0,tag:0"`
		Serial  *big.Int
		Alg     pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(outer.TBS.FullBytes, &tbs); err != nil {
		return Cert{}, true, err
	}
	if !tbs.Alg.Algorithm.Equal(OID) {
		return Cert{}, true, errors.New("mtc: TBSCertificate signature algorithm differs from the outer one")
	}
	p, err := ParseProof(outer.Sig.Bytes)
	if err != nil {
		return Cert{}, true, err
	}
	s := tbs.Serial
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 48), big.NewInt(1))
	idx := new(big.Int).And(s, mask).Uint64()
	logn := new(big.Int).Rsh(s, 48).Uint64()
	if idx < p.Start || idx >= p.End {
		return Cert{}, true, fmt.Errorf("mtc: serial's index %d outside the proof's subtree [%d, %d)", idx, p.Start, p.End)
	}
	return Cert{LogNumber: logn, Index: idx, Proof: p}, true, nil
}
