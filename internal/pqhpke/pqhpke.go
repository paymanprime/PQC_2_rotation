// Package pqhpke is single-shot HPKE (RFC 9180, base mode) with the
// MLKEM768-X25519 KEM of draft-ietf-hpke-pq, also known as X-Wing. It is
// what Stage 6 uses to encrypt the product's own exports (audit logs,
// evidence) to a customer's post-quantum public key, and to check that a
// customer's age post-quantum recipients are well formed.
//
// Go 1.26 added crypto/hpke with the same KEM; production builds (Go 1.27)
// use it, and this package exists so the code and its tests run on the Go
// 1.24 toolchain the earlier stages were tested with. It is checked
// against Python's cryptography HPKE in both directions.
package pqhpke

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
)

const (
	KEMXWing      = 0x647a // MLKEM768-X25519
	KDFHKDFSHA256 = 0x0001
	AEADAES128GCM = 0x0001
	AEADAES256GCM = 0x0002

	PublicKeySize  = mlkem.EncapsulationKeySize768 + 32 // 1216
	EncSize        = mlkem.CiphertextSize768 + 32       // 1120
	PrivateKeySize = 32                                 // the X-Wing seed
)

var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c} // `\./` + `/^\`

// PrivateKey is an X-Wing decapsulation key, kept as its 32-byte seed.
type PrivateKey struct {
	seed []byte
	m    *mlkem.DecapsulationKey768
	x    *ecdh.PrivateKey
}

// Expand returns the ML-KEM-768 seed (d || z) and the X25519 private key
// derived from an X-Wing seed with SHAKE256.
func Expand(seed []byte) (mlkemSeed, x25519Key []byte, err error) {
	if len(seed) != PrivateKeySize {
		return nil, nil, errors.New("pqhpke: X-Wing seed must be 32 bytes")
	}
	out := make([]byte, 96)
	h := sha3.NewSHAKE256()
	h.Write(seed)
	h.Read(out)
	return out[:64], out[64:], nil
}

func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	ms, xs, err := Expand(seed)
	if err != nil {
		return nil, err
	}
	m, err := mlkem.NewDecapsulationKey768(ms)
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPrivateKey(xs)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{append([]byte{}, seed...), m, x}, nil
}

func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, PrivateKeySize)
	rand.Read(seed)
	return NewPrivateKey(seed)
}

func (k *PrivateKey) Seed() []byte { return append([]byte{}, k.seed...) }

// PublicKey returns pk_M || pk_X.
func (k *PrivateKey) PublicKey() []byte {
	return append(k.m.EncapsulationKey().Bytes(), k.x.PublicKey().Bytes()...)
}

func combiner(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	for _, b := range [][]byte{ssM, ssX, ctX, pkX, xwingLabel} {
		h.Write(b)
	}
	return h.Sum(nil)
}

// Encapsulate returns the shared secret and enc = ct_M || ct_X.
func Encapsulate(pk []byte) (ss, enc []byte, err error) {
	if len(pk) != PublicKeySize {
		return nil, nil, errors.New("pqhpke: public key must be 1216 bytes")
	}
	pm, err := mlkem.NewEncapsulationKey768(pk[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, err
	}
	pkX := pk[mlkem.EncapsulationKeySize768:]
	px, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM := pm.Encapsulate()
	ek, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := ek.ECDH(px)
	if err != nil {
		return nil, nil, err
	}
	ctX := ek.PublicKey().Bytes()
	return combiner(ssM, ssX, ctX, pkX), append(ctM, ctX...), nil
}

func (k *PrivateKey) Decapsulate(enc []byte) ([]byte, error) {
	if len(enc) != EncSize {
		return nil, errors.New("pqhpke: enc must be 1120 bytes")
	}
	ssM, err := k.m.Decapsulate(enc[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, err
	}
	ctX := enc[mlkem.CiphertextSize768:]
	px, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, err
	}
	ssX, err := k.x.ECDH(px)
	if err != nil {
		return nil, err
	}
	return combiner(ssM, ssX, ctX, k.x.PublicKey().Bytes()), nil
}

// Suite is a KEM, KDF and AEAD choice; only X-Wing with HKDF-SHA256 is
// offered, with AES-128-GCM or AES-256-GCM.
type Suite struct{ AEAD uint16 }

func (s Suite) id() []byte {
	b := []byte("HPKE")
	for _, v := range []uint16{KEMXWing, KDFHKDFSHA256, s.AEAD} {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

func (s Suite) labeledExtract(salt []byte, label string, ikm []byte) []byte {
	in := append(append(append([]byte("HPKE-v1"), s.id()...), label...), ikm...)
	prk, _ := hkdf.Extract(sha256.New, in, salt)
	return prk
}

func (s Suite) labeledExpand(prk []byte, label string, info []byte, n int) []byte {
	in := binary.BigEndian.AppendUint16(nil, uint16(n))
	in = append(append(append(append(in, "HPKE-v1"...), s.id()...), label...), info...)
	out, _ := hkdf.Expand(sha256.New, prk, string(in), n)
	return out
}

func (s Suite) aead(ss, info []byte) (cipher.AEAD, []byte, error) {
	nk := 16
	switch s.AEAD {
	case AEADAES128GCM:
	case AEADAES256GCM:
		nk = 32
	default:
		return nil, nil, errors.New("pqhpke: unsupported AEAD")
	}
	ksc := append([]byte{0x00}, s.labeledExtract(nil, "psk_id_hash", nil)...)
	ksc = append(ksc, s.labeledExtract(nil, "info_hash", info)...)
	secret := s.labeledExtract(ss, "secret", nil)
	key := s.labeledExpand(secret, "key", ksc, nk)
	nonce := s.labeledExpand(secret, "base_nonce", ksc, 12)
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	g, err := cipher.NewGCM(b)
	return g, nonce, err
}

// Seal encrypts one message to pk and returns enc || ciphertext.
func (s Suite) Seal(pk, info, aad, plaintext []byte) ([]byte, error) {
	ss, enc, err := Encapsulate(pk)
	if err != nil {
		return nil, err
	}
	g, nonce, err := s.aead(ss, info)
	if err != nil {
		return nil, err
	}
	return g.Seal(enc, nonce, plaintext, aad), nil
}

var ErrOpen = errors.New("pqhpke: message does not decrypt")

// Open decrypts the output of Seal.
func (s Suite) Open(k *PrivateKey, info, aad, msg []byte) ([]byte, error) {
	if len(msg) < EncSize+16 {
		return nil, ErrOpen
	}
	ss, err := k.Decapsulate(msg[:EncSize])
	if err != nil {
		return nil, ErrOpen
	}
	g, nonce, err := s.aead(ss, info)
	if err != nil {
		return nil, err
	}
	pt, err := g.Open(nil, nonce, msg[EncSize:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}
