// Package cmk is customer-managed encryption (S6.7): a tenant's sensitive
// objects are encrypted with data keys that only the tenant's own KMS key,
// in the tenant's AWS account, can unwrap. The tenant sees every use in its
// CloudTrail, and can end the product's access at any moment by disabling
// the key or changing its policy; from then on the product fails closed.
//
// Data keys are cached briefly so that a scan does not call KMS per object.
// The cache bounds how long access outlives a revocation, so its limits
// (MaxAge, MaxUses) are part of the contract shown to the customer.
package cmk

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"
)

// KMS is the customer's key, reached through a role the customer's key
// policy names (cross-account).
type KMS interface {
	GenerateDataKey(ctx context.Context, keyARN string, encCtx map[string]string) (plain, wrapped []byte, err error)
	Decrypt(ctx context.Context, keyARN string, wrapped []byte, encCtx map[string]string) ([]byte, error)
}

// ErrUnavailable: the key is disabled, scheduled for deletion, or the
// policy no longer lets the product use it.
var ErrUnavailable = errors.New("cmk: the customer's key is unavailable")

// ErrOpen: the envelope does not belong to this tenant, purpose or object,
// or was altered.
var ErrOpen = errors.New("cmk: envelope does not open")

type Tenant struct{ ID, KeyARN string }

// Envelope is stored beside (or instead of) the object.
type Envelope struct {
	V       int    `json:"v"`
	Key     string `json:"key"`
	Wrapped []byte `json:"wrapped"`
	Nonce   []byte `json:"nonce"`
	CT      []byte `json:"ct"`
}

type entry struct {
	plain, wrapped []byte
	created        time.Time
	uses           int
}

type Keyring struct {
	KMS           KMS
	Now           func() time.Time
	MaxAge        time.Duration // default 5 minutes
	MaxUses       int           // default 10,000 objects per data key
	OnUnavailable func(tenant, keyARN string)
	// OnRestored is told once when a tenant's key works again after an
	// outage (recorded as cmk.key_restored).
	OnRestored func(tenant, keyARN string)

	mu    sync.Mutex
	seal  map[string]*entry // tenant|purpose|key -> current data key
	open  map[string]*entry // sha256(wrapped) -> unwrapped data key
	down  map[string]bool   // tenants already told their key is unavailable
	calls int
}

func (k *Keyring) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k *Keyring) limits() (time.Duration, int) {
	age, uses := k.MaxAge, k.MaxUses
	if age == 0 {
		age = 5 * time.Minute
	}
	if uses == 0 {
		uses = 10000
	}
	return age, uses
}

func encCtx(t Tenant, purpose string) map[string]string {
	return map[string]string{"tenant": t.ID, "purpose": purpose}
}

func aad(t Tenant, purpose, object, key string) []byte {
	return []byte(fmt.Sprintf("autopilot-cmk/v1|%s|%s|%s|%s", t.ID, purpose, object, key))
}

func (k *Keyring) fresh(e *entry) bool {
	age, uses := k.limits()
	return e != nil && k.now().Sub(e.created) < age && e.uses < uses
}

func (k *Keyring) unavailable(t Tenant, keyARN string, err error) error {
	k.mu.Lock()
	for key := range k.seal {
		if len(key) > len(t.ID) && key[:len(t.ID)+1] == t.ID+"|" {
			delete(k.seal, key)
		}
	}
	tell := !k.down[t.ID]
	if k.down == nil {
		k.down = map[string]bool{}
	}
	k.down[t.ID] = true
	k.mu.Unlock()
	if tell && k.OnUnavailable != nil {
		k.OnUnavailable(t.ID, keyARN) // once per outage; recorded as cmk.key_unavailable
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

func (k *Keyring) up(t Tenant, keyARN string) {
	k.mu.Lock()
	was := k.down[t.ID]
	delete(k.down, t.ID)
	k.mu.Unlock()
	if was && k.OnRestored != nil {
		k.OnRestored(t.ID, keyARN)
	}
}

// Seal encrypts one object.
func (k *Keyring) Seal(ctx context.Context, t Tenant, purpose, object string, plaintext []byte) (Envelope, error) {
	ck := t.ID + "|" + purpose + "|" + t.KeyARN
	k.mu.Lock()
	if k.seal == nil {
		k.seal, k.open = map[string]*entry{}, map[string]*entry{}
	}
	e := k.seal[ck]
	k.mu.Unlock()
	if !k.fresh(e) {
		plain, wrapped, err := k.KMS.GenerateDataKey(ctx, t.KeyARN, encCtx(t, purpose))
		k.mu.Lock()
		k.calls++
		k.mu.Unlock()
		if errors.Is(err, ErrUnavailable) {
			return Envelope{}, k.unavailable(t, t.KeyARN, err)
		}
		if err != nil {
			// Throttling or a network fault: not the customer's doing, so
			// not an outage to tell them about; the caller retries.
			return Envelope{}, fmt.Errorf("cmk: %w", err)
		}
		k.up(t, t.KeyARN)
		e = &entry{plain: plain, wrapped: wrapped, created: k.now()}
		k.mu.Lock()
		k.seal[ck] = e
		k.mu.Unlock()
	}
	k.mu.Lock()
	e.uses++
	k.mu.Unlock()
	g, err := gcm(e.plain)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, 12)
	rand.Read(nonce)
	return Envelope{V: 1, Key: t.KeyARN, Wrapped: e.wrapped, Nonce: nonce, CT: g.Seal(nil, nonce, plaintext, aad(t, purpose, object, t.KeyARN))}, nil
}

// Open decrypts an object. The envelope names the key that wrapped it, so
// objects sealed before a key change still open while that key is usable.
func (k *Keyring) Open(ctx context.Context, t Tenant, purpose, object string, env Envelope) ([]byte, error) {
	h := sha256.Sum256(env.Wrapped)
	ck := string(h[:])
	k.mu.Lock()
	if k.open == nil {
		k.seal, k.open = map[string]*entry{}, map[string]*entry{}
	}
	e := k.open[ck]
	k.mu.Unlock()
	if !k.fresh(e) {
		plain, err := k.KMS.Decrypt(ctx, env.Key, env.Wrapped, encCtx(t, purpose))
		k.mu.Lock()
		k.calls++
		k.mu.Unlock()
		if errors.Is(err, ErrUnavailable) {
			return nil, k.unavailable(t, env.Key, err)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrOpen, err)
		}
		k.up(t, env.Key)
		e = &entry{plain: plain, created: k.now()}
		k.mu.Lock()
		k.open[ck] = e
		k.mu.Unlock()
	}
	g, err := gcm(e.plain)
	if err != nil {
		return nil, err
	}
	pt, err := g.Open(nil, env.Nonce, env.CT, aad(t, purpose, object, env.Key))
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}

// Rewrap moves an object to the tenant's current key (after a key change).
func (k *Keyring) Rewrap(ctx context.Context, t Tenant, purpose, object string, env Envelope) (Envelope, error) {
	pt, err := k.Open(ctx, t, purpose, object, env)
	if err != nil {
		return Envelope{}, err
	}
	return k.Seal(ctx, t, purpose, object, pt)
}

// Calls reports how many KMS requests were made (for tests and metrics).
func (k *Keyring) Calls() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("cmk: data key must be 256 bits")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
