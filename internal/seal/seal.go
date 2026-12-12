// Package seal keeps a customer's secrets (a GitLab token, an identity
// provider's client secret) in the database without keeping them in
// plain text: AES-256-GCM under a data key the services receive from
// Secrets Manager at start, with what the secret belongs to as associated
// data, so a sealed value copied to another row does not open there.
//
// Keys are named, so a key can be rotated: the first key seals, every key
// opens. Sealed values carry the key's name.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Keys is the ring: the first key seals; all open.
type Keys struct {
	ids  []string
	aead map[string]cipher.AEAD
}

var (
	ErrNoKey  = errors.New("seal: no data key configured")
	ErrOpen   = errors.New("seal: the value does not open with any key for this owner")
	reservedV = byte(1)
)

// Parse reads "id:base64key,id:base64key" (DATA_KEYS). Each key is 32
// bytes; ids are letters, digits and dashes.
func Parse(s string) (*Keys, error) {
	k := &Keys{aead: map[string]cipher.AEAD{}}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, b64, ok := strings.Cut(part, ":")
		if !ok || id == "" || len(id) > 32 || strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return nil, fmt.Errorf("seal: key %q: want id:base64", id)
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("seal: key %s: want 32 bytes, base64", id)
		}
		if _, dup := k.aead[id]; dup {
			return nil, fmt.Errorf("seal: key %s twice", id)
		}
		blk, _ := aes.NewCipher(raw)
		g, _ := cipher.NewGCM(blk)
		k.ids = append(k.ids, id)
		k.aead[id] = g
	}
	if len(k.ids) == 0 {
		return nil, ErrNoKey
	}
	return k, nil
}

// Seal encrypts plaintext for owner (for example "gitlab:<tenant>:<id>").
// Layout: version, len(id), id, nonce, ciphertext.
func (k *Keys) Seal(owner string, plaintext []byte) ([]byte, error) {
	if k == nil || len(k.ids) == 0 {
		return nil, ErrNoKey
	}
	id := k.ids[0]
	g := k.aead[id]
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{reservedV, byte(len(id))}, id...)
	out = append(out, nonce...)
	return g.Seal(out, nonce, plaintext, []byte(owner)), nil
}

// Open decrypts a sealed value for owner.
func (k *Keys) Open(owner string, sealed []byte) ([]byte, error) {
	if k == nil || len(k.ids) == 0 {
		return nil, ErrNoKey
	}
	if len(sealed) < 2 || sealed[0] != reservedV || len(sealed) < 2+int(sealed[1]) {
		return nil, ErrOpen
	}
	id := string(sealed[2 : 2+int(sealed[1])])
	g, ok := k.aead[id]
	rest := sealed[2+int(sealed[1]):]
	if !ok || len(rest) < g.NonceSize()+g.Overhead() {
		return nil, ErrOpen
	}
	pt, err := g.Open(nil, rest[:g.NonceSize()], rest[g.NonceSize():], []byte(owner))
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}

// Current names the sealing key.
func (k *Keys) Current() string {
	if k == nil || len(k.ids) == 0 {
		return ""
	}
	return k.ids[0]
}
