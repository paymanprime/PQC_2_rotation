package runner

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// MemStore keeps the control plane's state in memory, for tests and for
// running the endpoint without a database.
type MemStore struct {
	mu      sync.Mutex
	tokens  map[[32]byte]memToken
	runners map[string]*memRunner // by runner name
	queue   map[string][]Job      // by tenant
	owner   map[string]string     // job ID -> tenant
	results map[string]Result
	hellos  map[string]Hello
}

type memToken struct {
	tenant  string
	expires time.Time
	used    bool
}

type memRunner struct {
	tenant, serial string
	revoked        bool
}

func NewMemStore() *MemStore {
	return &MemStore{tokens: map[[32]byte]memToken{}, runners: map[string]*memRunner{}, queue: map[string][]Job{},
		owner: map[string]string{}, results: map[string]Result{}, hellos: map[string]Hello{}}
}

// NewToken makes a one-time enrolment token for a tenant, valid a day.
func (m *MemStore) NewToken(tenant string, now time.Time) string {
	b := make([]byte, 24)
	rand.Read(b)
	t := hex.EncodeToString(b)
	m.mu.Lock()
	m.tokens[sha256.Sum256([]byte(t))] = memToken{tenant: tenant, expires: now.Add(24 * time.Hour)}
	m.mu.Unlock()
	return t
}

// Enqueue queues a job for a tenant (and for one runner if j.Runner is set).
func (m *MemStore) Enqueue(tenant string, j Job) {
	m.mu.Lock()
	m.queue[tenant] = append(m.queue[tenant], j)
	m.owner[j.ID] = tenant
	m.mu.Unlock()
}

// Revoke stops a runner from polling, posting or renewing.
func (m *MemStore) Revoke(runner string) {
	m.mu.Lock()
	if r := m.runners[runner]; r != nil {
		r.revoked = true
	}
	m.mu.Unlock()
}

// Results returns a copy of the results posted so far, by job ID.
func (m *MemStore) Results() map[string]Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]Result, len(m.results))
	for k, v := range m.results {
		out[k] = v
	}
	return out
}

// HelloOf returns what a runner last reported about itself.
func (m *MemStore) HelloOf(runner string) Hello {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hellos[runner]
}

func (m *MemStore) Redeem(_ context.Context, hash []byte) (string, error) {
	var k [32]byte
	copy(k[:], hash)
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[k]
	if !ok || t.used || time.Now().After(t.expires) {
		return "", ErrToken
	}
	t.used = true
	m.tokens[k] = t
	return t.tenant, nil
}

func (m *MemStore) Enrolled(_ context.Context, tenant, runner, serial string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.runners[runner]; r != nil {
		if r.tenant != tenant {
			return ErrToken
		}
		r.serial = serial
		return nil
	}
	m.runners[runner] = &memRunner{tenant: tenant, serial: serial}
	return nil
}

func (m *MemStore) Current(_ context.Context, tenant, runner, serial string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runners[runner]
	return r != nil && !r.revoked && r.tenant == tenant && r.serial == serial, nil
}

func (m *MemStore) Hello(_ context.Context, _, runner string, h Hello) error {
	m.mu.Lock()
	m.hellos[runner] = h
	m.mu.Unlock()
	return nil
}

func (m *MemStore) Next(_ context.Context, tenant, runner string) (*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.queue[tenant]
	for i, j := range q {
		if j.Runner == "" || j.Runner == runner {
			m.queue[tenant] = append(q[:i:i], q[i+1:]...)
			return &j, nil
		}
	}
	return nil, nil
}

func (m *MemStore) Complete(_ context.Context, tenant, _ string, res Result) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.owner[res.JobID] != tenant {
		return false, nil
	}
	if _, done := m.results[res.JobID]; done {
		return false, nil
	}
	m.results[res.JobID] = res
	return true, nil
}
