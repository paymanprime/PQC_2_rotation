// Package scim is the SCIM 2.0 provisioning endpoint (RFC 7643, RFC 7644)
// for enterprise tenants (S6.5): the customer's identity provider creates,
// updates and deactivates the people who may sign in, and maps groups to
// roles. Deactivation must work on the first request, because it is how a
// leaver's access ends: the handler normalises the request shapes the two
// largest providers actually send (Entra's capitalised operations and
// string booleans, Okta's path-less replace) before applying anything.
//
// Every request runs in one transaction of the tenant's Directory, so it is
// applied whole or not at all, and its effects (sessions ended, API tokens
// revoked, audit events) commit with it.
package scim

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const (
	SchemaUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaList  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaPatch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaError = "urn:ietf:params:scim:api:messages:2.0:Error"
)

type User struct {
	ID         string `json:"id"`
	ExternalID string `json:"externalId,omitempty"`
	UserName   string `json:"userName"`
	Active     bool   `json:"active"`
	Email      string `json:"-"`
	Version    int    `json:"-"`
}

type Group struct {
	ID          string
	DisplayName string
	Members     map[string]bool
}

var (
	// ErrConflict: another user of the tenant has this userName, ignoring case.
	ErrConflict = errors.New("scim: userName already exists")
	// ErrUnauthorized: the bearer token is not a tenant's.
	ErrUnauthorized = errors.New("scim: invalid bearer token")
)

// MaxResults is the most a list returns in one page.
const MaxResults = 200

// Directory is one tenant's provisioned people and groups, inside one
// transaction.
type Directory interface {
	// Users lists users, all (attr "") or those whose userName (ignoring
	// case) or externalId equals value, by id, at most limit after offset.
	Users(attr, value string, offset, limit int) ([]User, int, error)
	User(id string) (*User, error) // nil, nil when there is none
	CreateUser(u User) error       // ErrConflict when the userName is taken
	UpdateUser(u User) error       // ErrConflict when the new userName is taken
	DeleteUser(id string) error    // also takes the user out of every group
	Groups(displayName string) ([]Group, error)
	Group(id string) (*Group, error)
	CreateGroup(g Group) error
	UpdateGroup(g Group) error
	DeleteGroup(id string) error
	// Deactivated ends the user's sessions and revokes their API tokens, in
	// the same transaction as the change that deactivated them.
	Deactivated(u User) error
	// Audit records what the provider did (scim.user_created, ...).
	Audit(action string, u User) error
}

// Backend finds the tenant a token belongs to and runs a request in it.
type Backend interface {
	Tenant(ctx context.Context, tokenSHA256 [32]byte) (string, error)
	Tx(ctx context.Context, tenant string, fn func(Directory) error) error
}

// Handler serves /scim/v2/ for every tenant; the bearer token decides which.
type Handler struct {
	Backend Backend
}

func HashToken(tok string) [32]byte { return sha256.Sum256([]byte(tok)) }

// NewToken returns a provisioning token: shown once, stored as its hash.
func NewToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return "scim_" + hex.EncodeToString(b)
}

type httpError struct {
	status   int
	scimType string
	detail   string
}

func (e httpError) Error() string { return e.detail }

func fail(status int, scimType, detail string) error { return httpError{status, scimType, detail} }

func writeErr(w http.ResponseWriter, status int, scimType, detail string) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	m := map[string]any{"schemas": []string{SchemaError}, "status": strconv.Itoa(status), "detail": detail}
	if scimType != "" {
		m["scimType"] = scimType
	}
	json.NewEncoder(w).Encode(m)
}

type reply struct {
	status int
	body   any
}

func userJSON(u User) map[string]any {
	m := map[string]any{"schemas": []string{SchemaUser}, "id": u.ID, "userName": u.UserName, "active": u.Active,
		"meta": map[string]any{"resourceType": "User", "version": fmt.Sprintf(`W/"%d"`, u.Version)}}
	if u.ExternalID != "" {
		m["externalId"] = u.ExternalID
	}
	if u.Email != "" {
		m["emails"] = []map[string]any{{"value": u.Email, "primary": true}}
	}
	return m
}

func groupJSON(g Group) map[string]any {
	members := []map[string]string{}
	for _, id := range sortedKeys(g.Members) {
		members = append(members, map[string]string{"value": id})
	}
	return map[string]any{"schemas": []string{SchemaGroup}, "id": g.ID, "displayName": g.DisplayName, "members": members,
		"meta": map[string]any{"resourceType": "Group"}}
}

func newID() string { b := make([]byte, 12); rand.Read(b); return hex.EncodeToString(b) }

var reFilter = regexp.MustCompile(`^\s*(userName|externalId|displayName)\s+eq\s+"([^"]*)"\s*$`)

func list(items []map[string]any, total, start int) map[string]any {
	if items == nil {
		items = []map[string]any{}
	}
	return map[string]any{"schemas": []string{SchemaList}, "totalResults": total, "startIndex": start, "itemsPerPage": len(items), "Resources": items}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		writeErr(w, 401, "", "invalid bearer token")
		return
	}
	tenant, err := h.Backend.Tenant(r.Context(), HashToken(strings.TrimSpace(tok)))
	if errors.Is(err, ErrUnauthorized) {
		writeErr(w, 401, "", "invalid bearer token")
		return
	}
	if err != nil {
		writeErr(w, 503, "", "unavailable")
		return
	}
	var body map[string]any
	if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if json.Unmarshal(b, &body) != nil {
			writeErr(w, 400, "invalidSyntax", "body is not JSON")
			return
		}
	}
	var out reply
	err = h.Backend.Tx(r.Context(), tenant, func(d Directory) error {
		var err error
		out, err = route(d, r, body)
		return err
	})
	var he httpError
	switch {
	case errors.As(err, &he):
		writeErr(w, he.status, he.scimType, he.detail)
	case err != nil:
		writeErr(w, 503, "", "unavailable")
	case out.body == nil:
		w.WriteHeader(out.status)
	default:
		w.Header().Set("Content-Type", "application/scim+json")
		w.WriteHeader(out.status)
		json.NewEncoder(w).Encode(out.body)
	}
}

func paging(r *http.Request) (offset, limit, start int) {
	start, limit = 1, MaxResults
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 1 {
		start = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil && v >= 0 && v < MaxResults {
		limit = v
	}
	return start - 1, limit, start
}

func route(d Directory, r *http.Request, body map[string]any) (reply, error) {
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/scim/v2"), "/"), "/")
	switch {
	case parts[0] == "ServiceProviderConfig":
		return reply{200, map[string]any{"patch": map[string]bool{"supported": true}, "filter": map[string]any{"supported": true, "maxResults": MaxResults},
			"bulk": map[string]bool{"supported": false}, "etag": map[string]bool{"supported": true}, "changePassword": map[string]bool{"supported": false},
			"sort": map[string]bool{"supported": false}, "authenticationSchemes": []map[string]string{{"type": "oauthbearertoken", "name": "Bearer token"}}}}, nil
	case parts[0] == "Users" && len(parts) == 1 && r.Method == "GET":
		attr, value := "", ""
		if f := r.URL.Query().Get("filter"); f != "" {
			m := reFilter.FindStringSubmatch(f)
			if m == nil || m[1] == "displayName" {
				return reply{}, fail(400, "invalidFilter", "only userName eq and externalId eq are supported")
			}
			attr, value = m[1], m[2]
		}
		offset, limit, start := paging(r)
		us, total, err := d.Users(attr, value, offset, limit)
		if err != nil {
			return reply{}, err
		}
		var items []map[string]any
		for _, u := range us {
			items = append(items, userJSON(u))
		}
		return reply{200, list(items, total, start)}, nil
	case parts[0] == "Users" && len(parts) == 1 && r.Method == "POST":
		name, _ := body["userName"].(string)
		if strings.TrimSpace(name) == "" {
			return reply{}, fail(400, "invalidValue", "userName is required")
		}
		u := User{ID: newID(), UserName: name, Active: true, Version: 1}
		if a, present := body["active"]; present {
			if _, ok := boolish(a); !ok {
				return reply{}, fail(400, "invalidValue", "active must be a boolean")
			}
		}
		applyUser(&u, body)
		if err := d.CreateUser(u); err != nil {
			return reply{}, conflict(err)
		}
		if err := d.Audit("scim.user_created", u); err != nil {
			return reply{}, err
		}
		if !u.Active {
			if err := d.Deactivated(u); err != nil {
				return reply{}, err
			}
		}
		return reply{201, userJSON(u)}, nil
	case parts[0] == "Users" && len(parts) == 2:
		u, err := d.User(parts[1])
		if err != nil {
			return reply{}, err
		}
		if u == nil {
			return reply{}, fail(404, "", "no such user")
		}
		if inm := r.Header.Get("If-Match"); inm != "" && inm != fmt.Sprintf(`W/"%d"`, u.Version) && r.Method != "GET" {
			return reply{}, fail(412, "", "version mismatch")
		}
		before := *u
		switch r.Method {
		case "GET":
			return reply{200, userJSON(*u)}, nil
		case "PUT":
			if a, present := body["active"]; present {
				if _, ok := boolish(a); !ok {
					return reply{}, fail(400, "invalidValue", "active must be a boolean")
				}
			}
			applyUser(u, body)
		case "PATCH":
			if err := patchUser(u, body); err != nil {
				return reply{}, fail(400, "invalidValue", err.Error())
			}
		case "DELETE":
			if err := d.DeleteUser(u.ID); err != nil {
				return reply{}, err
			}
			if err := d.Deactivated(*u); err != nil {
				return reply{}, err
			}
			return reply{204, nil}, d.Audit("scim.user_deleted", *u)
		default:
			return reply{}, fail(405, "", "method not allowed")
		}
		if strings.TrimSpace(u.UserName) == "" {
			return reply{}, fail(400, "invalidValue", "userName is required")
		}
		u.Version++
		if err := d.UpdateUser(*u); err != nil {
			return reply{}, conflict(err)
		}
		switch {
		case before.Active && !u.Active:
			if err := d.Deactivated(*u); err != nil {
				return reply{}, err
			}
			if err := d.Audit("scim.user_deactivated", *u); err != nil {
				return reply{}, err
			}
		case !before.Active && u.Active:
			if err := d.Audit("scim.user_reactivated", *u); err != nil {
				return reply{}, err
			}
		}
		return reply{200, userJSON(*u)}, nil
	case parts[0] == "Groups" && len(parts) == 1 && r.Method == "GET":
		name := ""
		if f := r.URL.Query().Get("filter"); f != "" {
			m := reFilter.FindStringSubmatch(f)
			if m == nil || m[1] != "displayName" {
				return reply{}, fail(400, "invalidFilter", "only displayName eq is supported")
			}
			name = m[2]
		}
		gs, err := d.Groups(name)
		if err != nil {
			return reply{}, err
		}
		var items []map[string]any
		for _, g := range gs {
			items = append(items, groupJSON(g))
		}
		return reply{200, list(items, len(items), 1)}, nil
	case parts[0] == "Groups" && len(parts) == 1 && r.Method == "POST":
		name, _ := body["displayName"].(string)
		if strings.TrimSpace(name) == "" {
			return reply{}, fail(400, "invalidValue", "displayName is required")
		}
		g := Group{ID: newID(), DisplayName: name, Members: map[string]bool{}}
		if err := addMembers(d, &g, body["members"]); err != nil {
			return reply{}, err
		}
		if err := d.CreateGroup(g); err != nil {
			return reply{}, err
		}
		return reply{201, groupJSON(g)}, nil
	case parts[0] == "Groups" && len(parts) == 2:
		g, err := d.Group(parts[1])
		if err != nil {
			return reply{}, err
		}
		if g == nil {
			return reply{}, fail(404, "", "no such group")
		}
		switch r.Method {
		case "GET":
			return reply{200, groupJSON(*g)}, nil
		case "PATCH":
			if err := patchGroup(d, g, body); err != nil {
				var he httpError
				if errors.As(err, &he) {
					return reply{}, err
				}
				return reply{}, fail(400, "invalidValue", err.Error())
			}
			return reply{204, nil}, d.UpdateGroup(*g)
		case "DELETE":
			return reply{204, nil}, d.DeleteGroup(g.ID)
		}
		return reply{}, fail(405, "", "method not allowed")
	}
	return reply{}, fail(404, "", "not supported")
}

func conflict(err error) error {
	if errors.Is(err, ErrConflict) {
		return fail(409, "uniqueness", "userName already exists")
	}
	return err
}

func applyUser(u *User, b map[string]any) {
	if v, ok := b["userName"].(string); ok && v != "" {
		u.UserName = v
	}
	if v, ok := b["externalId"].(string); ok {
		u.ExternalID = v
	}
	if v, ok := boolish(b["active"]); ok {
		u.Active = v
	}
	if es, ok := b["emails"].([]any); ok && len(es) > 0 {
		if e, ok := es[0].(map[string]any); ok {
			u.Email, _ = e["value"].(string)
		}
	}
}

// boolish accepts JSON booleans and the strings "True"/"False" that Entra
// sends by default; anything else is not a boolean.
func boolish(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(x) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

type op struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

func ops(b map[string]any) ([]op, error) {
	raw, _ := json.Marshal(b["Operations"])
	var out []op
	if json.Unmarshal(raw, &out) != nil || len(out) == 0 {
		return nil, errors.New("no Operations")
	}
	for i := range out {
		out[i].Op = strings.ToLower(out[i].Op) // Entra: "Replace", "Add", "Remove"
		if out[i].Op != "add" && out[i].Op != "replace" && out[i].Op != "remove" {
			return nil, fmt.Errorf("unknown op %q", out[i].Op)
		}
	}
	return out, nil
}

// patchUser applies the whole request or nothing.
func patchUser(u *User, b map[string]any) error {
	list, err := ops(b)
	if err != nil {
		return err
	}
	next := *u
	for _, o := range list {
		if o.Path == "" { // Okta: {"op":"replace","value":{"active":false}}
			m, ok := o.Value.(map[string]any)
			if !ok {
				return errors.New("path-less operation needs an object value")
			}
			if a, present := m["active"]; present {
				if _, ok := boolish(a); !ok {
					return errors.New("active must be a boolean")
				}
			}
			applyUser(&next, m)
			continue
		}
		switch strings.ToLower(o.Path) {
		case "active":
			v, ok := boolish(o.Value)
			if !ok {
				return errors.New("active must be a boolean")
			}
			next.Active = v
		case "username":
			s, _ := o.Value.(string)
			if strings.TrimSpace(s) == "" {
				return errors.New("userName must not be empty")
			}
			next.UserName = s
		case "externalid":
			s, _ := o.Value.(string)
			next.ExternalID = s
		case `emails[type eq "work"].value`, "emails":
			if s, ok := o.Value.(string); ok {
				next.Email = s
			}
		default:
			// Attributes the product does not keep (name.givenName, title)
			// are accepted and ignored, as providers send them routinely.
		}
	}
	*u = next
	return nil
}

func addMembers(d Directory, g *Group, v any) error {
	list, _ := v.([]any)
	for _, m := range list {
		if mm, ok := m.(map[string]any); ok {
			if id, ok := mm["value"].(string); ok {
				u, err := d.User(id)
				if err != nil {
					return err
				}
				if u != nil {
					g.Members[id] = true
				}
			}
		}
	}
	return nil
}

var reMemberPath = regexp.MustCompile(`(?i)^members\[value eq "([^"]+)"\]$`)

func patchGroup(d Directory, g *Group, b map[string]any) error {
	list, err := ops(b)
	if err != nil {
		return err
	}
	next := Group{ID: g.ID, DisplayName: g.DisplayName, Members: map[string]bool{}}
	for id := range g.Members {
		next.Members[id] = true
	}
	for _, o := range list {
		switch {
		case strings.EqualFold(o.Path, "members") && o.Op == "add":
			if err := addMembers(d, &next, o.Value); err != nil {
				return err
			}
		case strings.EqualFold(o.Path, "members") && o.Op == "remove":
			if o.Value == nil {
				next.Members = map[string]bool{}
			}
			list, _ := o.Value.([]any)
			for _, m := range list {
				if mm, ok := m.(map[string]any); ok {
					if id, ok := mm["value"].(string); ok {
						delete(next.Members, id)
					}
				}
			}
		case reMemberPath.MatchString(o.Path) && o.Op == "remove":
			delete(next.Members, reMemberPath.FindStringSubmatch(o.Path)[1])
		case strings.EqualFold(o.Path, "displayName") || (o.Path == "" && o.Op == "replace"):
			if s, ok := o.Value.(string); ok {
				next.DisplayName = s
			} else if m, ok := o.Value.(map[string]any); ok {
				if s, ok := m["displayName"].(string); ok {
					next.DisplayName = s
				}
			}
		case strings.EqualFold(o.Path, "members") && o.Op == "replace":
			next.Members = map[string]bool{}
			if err := addMembers(d, &next, o.Value); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported group operation %s %q", o.Op, o.Path)
		}
	}
	if strings.TrimSpace(next.DisplayName) == "" {
		return errors.New("displayName must not be empty")
	}
	*g = next
	return nil
}
