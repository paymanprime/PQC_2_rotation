package scim

import (
	"context"
	"crypto/subtle"
	"sort"
	"strings"
	"sync"
)

// Memory is a Backend in memory, for tests: each request works on a copy
// of the tenant's directory, committed only when the request succeeds.
// Production keeps the directory in PostgreSQL (internal/store).
type Memory struct {
	mu     sync.Mutex
	tokens map[[32]byte]string
	users  map[string]map[string]User
	groups map[string]map[string]Group
	// OnDeactivated is told, after commit, of each user whose sessions and
	// tokens were ended.
	OnDeactivated func(tenant, userID string)
	// RolesFor maps the display names of a user's groups to a role.
	RolesFor func(groups []string) string
	// Events lists the audit events recorded, "tenant action userName".
	Events []string
}

// NewMemory takes tokens (in plain text) and the tenant each opens.
func NewMemory(tokens map[string]string) *Memory {
	m := &Memory{tokens: map[[32]byte]string{}, users: map[string]map[string]User{}, groups: map[string]map[string]Group{}}
	for tok, t := range tokens {
		m.tokens[HashToken(tok)] = t
	}
	return m
}

func (m *Memory) Tenant(_ context.Context, h [32]byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	found := ""
	for k, t := range m.tokens { // constant time over every entry
		if subtle.ConstantTimeCompare(k[:], h[:]) == 1 {
			found = t
		}
	}
	if found == "" {
		return "", ErrUnauthorized
	}
	return found, nil
}

type memDir struct {
	tenant      string
	users       map[string]User
	groups      map[string]Group
	deactivated []string
	events      []string
}

func (m *Memory) Tx(_ context.Context, tenant string, fn func(Directory) error) error {
	m.mu.Lock()
	d := &memDir{tenant: tenant, users: map[string]User{}, groups: map[string]Group{}}
	for id, u := range m.users[tenant] {
		d.users[id] = u
	}
	for id, g := range m.groups[tenant] {
		c := Group{ID: g.ID, DisplayName: g.DisplayName, Members: map[string]bool{}}
		for k := range g.Members {
			c.Members[k] = true
		}
		d.groups[id] = c
	}
	m.mu.Unlock()
	if err := fn(d); err != nil {
		return err
	}
	m.mu.Lock()
	m.users[tenant], m.groups[tenant] = d.users, d.groups
	m.Events = append(m.Events, d.events...)
	m.mu.Unlock()
	for _, id := range d.deactivated {
		if m.OnDeactivated != nil {
			m.OnDeactivated(tenant, id)
		}
	}
	return nil
}

// Role returns a user's role from the groups they are in.
func (m *Memory) Role(tenant, userID string) string {
	m.mu.Lock()
	var names []string
	for _, g := range m.groups[tenant] {
		if g.Members[userID] {
			names = append(names, g.DisplayName)
		}
	}
	m.mu.Unlock()
	sort.Strings(names)
	if m.RolesFor == nil {
		return "viewer"
	}
	return m.RolesFor(names)
}

func (d *memDir) Users(attr, value string, offset, limit int) ([]User, int, error) {
	var out []User
	for _, id := range sortedKeys(d.users) {
		u := d.users[id]
		if (attr == "userName" && !strings.EqualFold(u.UserName, value)) || (attr == "externalId" && u.ExternalID != value) {
			continue
		}
		out = append(out, u)
	}
	total := len(out)
	if offset > len(out) {
		offset = len(out)
	}
	out = out[offset:]
	if len(out) > limit {
		out = out[:limit]
	}
	return out, total, nil
}

func (d *memDir) User(id string) (*User, error) {
	u, ok := d.users[id]
	if !ok {
		return nil, nil
	}
	return &u, nil
}

func (d *memDir) taken(u User) bool {
	for id, o := range d.users {
		if id != u.ID && strings.EqualFold(o.UserName, u.UserName) {
			return true
		}
	}
	return false
}

func (d *memDir) CreateUser(u User) error {
	if d.taken(u) {
		return ErrConflict
	}
	d.users[u.ID] = u
	return nil
}

func (d *memDir) UpdateUser(u User) error {
	if d.taken(u) {
		return ErrConflict
	}
	d.users[u.ID] = u
	return nil
}

func (d *memDir) DeleteUser(id string) error {
	delete(d.users, id)
	for _, g := range d.groups {
		delete(g.Members, id)
	}
	return nil
}

func (d *memDir) Groups(name string) ([]Group, error) {
	var out []Group
	for _, id := range sortedKeys(d.groups) {
		if name == "" || d.groups[id].DisplayName == name {
			out = append(out, d.groups[id])
		}
	}
	return out, nil
}

func (d *memDir) Group(id string) (*Group, error) {
	g, ok := d.groups[id]
	if !ok {
		return nil, nil
	}
	return &g, nil
}

func (d *memDir) CreateGroup(g Group) error { d.groups[g.ID] = g; return nil }
func (d *memDir) UpdateGroup(g Group) error { d.groups[g.ID] = g; return nil }
func (d *memDir) DeleteGroup(id string) error {
	delete(d.groups, id)
	return nil
}

func (d *memDir) Deactivated(u User) error {
	d.deactivated = append(d.deactivated, u.ID)
	return nil
}

func (d *memDir) Audit(action string, u User) error {
	d.events = append(d.events, d.tenant+" "+action+" "+u.UserName)
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
