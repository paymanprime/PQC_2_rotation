package cmk

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"sort"
	"strings"
	"sync"
)

// fakeKMS models the parts of AWS KMS the contract depends on: a key can
// be disabled, its policy can stop naming the product's role, and a
// ciphertext only decrypts under the same key and encryption context.
type fakeKMS struct {
	mu       sync.Mutex
	master   map[string][]byte
	disabled map[string]bool
	denied   map[string]bool
	log      []string // CloudTrail, as the customer sees it
}

func newFake(keys ...string) *fakeKMS {
	f := &fakeKMS{master: map[string][]byte{}, disabled: map[string]bool{}, denied: map[string]bool{}}
	for _, k := range keys {
		m := make([]byte, 32)
		rand.Read(m)
		f.master[k] = m
	}
	return f
}

func ctxString(c map[string]string) string {
	var ks []string
	for k, v := range c {
		ks = append(ks, k+"="+v)
	}
	sort.Strings(ks)
	return strings.Join(ks, ",")
}

func (f *fakeKMS) check(key string) error {
	switch {
	case f.master[key] == nil:
		return errors.New("NotFoundException")
	case f.disabled[key]:
		return errors.Join(ErrUnavailable, errors.New("DisabledException"))
	case f.denied[key]:
		return errors.Join(ErrUnavailable, errors.New("AccessDeniedException"))
	}
	return nil
}

func (f *fakeKMS) GenerateDataKey(_ context.Context, key string, c map[string]string) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "GenerateDataKey "+key+" "+ctxString(c))
	if err := f.check(key); err != nil {
		return nil, nil, err
	}
	dk := make([]byte, 32)
	rand.Read(dk)
	b, _ := aes.NewCipher(f.master[key])
	g, _ := cipher.NewGCM(b)
	n := make([]byte, 12)
	rand.Read(n)
	return dk, append(n, g.Seal(nil, n, dk, []byte(key+"|"+ctxString(c)))...), nil
}

func (f *fakeKMS) Decrypt(_ context.Context, key string, w []byte, c map[string]string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "Decrypt "+key+" "+ctxString(c))
	if err := f.check(key); err != nil {
		return nil, err
	}
	b, _ := aes.NewCipher(f.master[key])
	g, _ := cipher.NewGCM(b)
	if len(w) < 12 {
		return nil, errors.New("InvalidCiphertextException")
	}
	dk, err := g.Open(nil, w[:12], w[12:], []byte(key+"|"+ctxString(c)))
	if err != nil {
		return nil, errors.New("InvalidCiphertextException")
	}
	return dk, nil
}
