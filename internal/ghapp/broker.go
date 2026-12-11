package ghapp

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Token is an installation access token. GitHub issues it for one hour.
type Token struct {
	Value       string            `json:"token"`
	ExpiresAt   time.Time         `json:"expires_at"`
	Permissions map[string]string `json:"permissions"`
	Repos       []string          `json:"-"`
}

// Scope is what a job asks for: named repositories and the least
// permissions that let it work.
type Scope struct {
	Installation int64
	Repos        []string          // repository names without owner
	Permissions  map[string]string // e.g. {"contents": "read"}
}

func (s Scope) key() string {
	repos := slices.Clone(s.Repos)
	slices.Sort(repos)
	var perms []string
	for k, v := range s.Permissions {
		perms = append(perms, k+"="+v)
	}
	slices.Sort(perms)
	return fmt.Sprintf("%d|%s|%s", s.Installation, strings.Join(repos, ","), strings.Join(perms, ","))
}

// Standard scopes for the jobs that touch GitHub.
func ScanScope(inst int64, repo string) Scope {
	return Scope{inst, []string{repo}, map[string]string{"contents": "read", "metadata": "read"}}
}

func ChangeScope(inst int64, repo string) Scope {
	return Scope{inst, []string{repo}, map[string]string{
		"contents": "write", "pull_requests": "write", "checks": "write", "metadata": "read"}}
}

// AdminScope is for deploy-key jobs only: listing deploy keys needs the
// administration permission at read level, adding or deleting one at
// write level. It is an optional permission: a customer grants it to use
// deploy-key rotation, and no other job's token carries it.
func AdminScope(inst int64, repo, level string) Scope {
	return Scope{inst, []string{repo}, map[string]string{"administration": level, "metadata": "read"}}
}

// Broker holds the app's signing key (through Signer) and hands out
// installation tokens narrowed to one job's scope. It is the only component
// that can authenticate as the app.
type Broker struct {
	AppID      string
	Signer     Signer
	Base       string
	APIVersion string // DefaultAPIVersion when empty
	HTTP       *http.Client
	Now        func() time.Time
	mu         sync.Mutex
	cache      map[string]Token
	Issued     int // tokens requested from GitHub, for tests and metrics
}

// RefreshBefore is how long before expiry a cached token is replaced, so a
// job never starts with a token that dies halfway through.
const RefreshBefore = 10 * time.Minute

func (b *Broker) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// Token returns a token for the scope, from cache when it has at least
// RefreshBefore left. It refuses a token whose permissions exceed the
// request, which would mean the request was not honoured.
func (b *Broker) Token(ctx context.Context, s Scope) (Token, error) {
	k := s.key()
	b.mu.Lock()
	if t, ok := b.cache[k]; ok && t.ExpiresAt.Sub(b.now()) > RefreshBefore {
		b.mu.Unlock()
		return t, nil
	}
	b.mu.Unlock()
	jwt, err := AppJWT(ctx, b.AppID, b.now(), b.Signer)
	if err != nil {
		return Token{}, err
	}
	c := &Client{Base: b.Base, APIVersion: b.APIVersion, HTTP: b.HTTP, UserAgent: "rotation-autopilot",
		Auth: func(context.Context) (string, error) { return jwt, nil }}
	var t Token
	var raw struct {
		Token
		Repositories []struct {
			Name string `json:"name"`
		} `json:"repositories"`
	}
	req := map[string]any{"permissions": s.Permissions}
	if len(s.Repos) > 0 {
		req["repositories"] = s.Repos
	}
	if err := c.Do(ctx, http.MethodPost, fmt.Sprintf("/app/installations/%d/access_tokens", s.Installation), req, &raw); err != nil {
		return Token{}, err
	}
	t = raw.Token
	for _, r := range raw.Repositories {
		t.Repos = append(t.Repos, r.Name)
	}
	for p, lvl := range t.Permissions {
		want, ok := s.Permissions[p]
		if !ok || (want == "read" && lvl == "write") {
			return Token{}, fmt.Errorf("token broader than requested: %s=%s", p, lvl)
		}
	}
	if len(s.Repos) > 0 && len(t.Repos) != len(s.Repos) {
		return Token{}, fmt.Errorf("token covers %d repositories, asked for %d", len(t.Repos), len(s.Repos))
	}
	b.mu.Lock()
	if b.cache == nil {
		b.cache = map[string]Token{}
	}
	b.cache[k] = t
	b.Issued++
	b.mu.Unlock()
	return t, nil
}

// Client returns a REST client that authenticates with tokens for the scope.
func (b *Broker) Client(s Scope) *Client {
	return &Client{Base: b.Base, APIVersion: b.APIVersion, HTTP: b.HTTP, UserAgent: "rotation-autopilot", MaxWait: 2 * time.Minute, Remaining: -1,
		Auth: func(ctx context.Context) (string, error) {
			t, err := b.Token(ctx, s)
			return t.Value, err
		}}
}

// AppClient authenticates as the app itself (JWT), for /app endpoints.
func (b *Broker) AppClient() *Client {
	return &Client{Base: b.Base, APIVersion: b.APIVersion, HTTP: b.HTTP, UserAgent: "rotation-autopilot", MaxWait: 2 * time.Minute, Remaining: -1,
		Auth: func(ctx context.Context) (string, error) { return AppJWT(ctx, b.AppID, b.now(), b.Signer) }}
}
