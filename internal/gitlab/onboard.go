package gitlab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Onboarding (S5.2b): what the product reaches through a token, the
// webhooks it registers itself, and the events it reads.

// Project is a project a connection reaches.
type Project struct {
	ID            int64  `json:"id"`
	Path          string `json:"path_with_namespace"`
	DefaultBranch string `json:"default_branch"`
	WebURL        string `json:"web_url"`
	Archived      bool   `json:"archived"`
	EmptyRepo     bool   `json:"empty_repo"`
}

// MaxProjects bounds one connection's discovery; a larger group is
// connected by subgroup.
const MaxProjects = 2000

// Discover lists the projects under a namespace: a group's projects,
// subgroups included, or the one project the namespace names. Archived and
// empty projects are left out: there is nothing to change in them.
func Discover(ctx context.Context, c *Client, namespace string) ([]Project, error) {
	var g struct {
		ID       int64  `json:"id"`
		FullPath string `json:"full_path"`
	}
	err := c.Do(ctx, http.MethodGet, "/groups/"+P(namespace), nil, &g)
	if IsStatus(err, http.StatusNotFound) {
		var p Project
		if err := c.Do(ctx, http.MethodGet, "/projects/"+P(namespace), nil, &p); err != nil {
			return nil, err
		}
		if p.Path == "" {
			p.Path = namespace
		}
		return keep([]Project{p}), nil
	}
	if err != nil {
		return nil, err
	}
	var all []Project
	for page := 1; ; page++ {
		var ps []Project
		q := url.Values{"include_subgroups": {"true"}, "archived": {"false"}, "per_page": {"100"}, "page": {fmt.Sprint(page)}, "order_by": {"id"}, "sort": {"asc"}}
		if err := c.Do(ctx, http.MethodGet, "/groups/"+P(namespace)+"/projects?"+q.Encode(), nil, &ps); err != nil {
			return nil, err
		}
		all = append(all, ps...)
		if len(ps) < 100 {
			break
		}
		if len(all) >= MaxProjects {
			return nil, fmt.Errorf("gitlab: %s holds more than %d projects; connect its subgroups one by one", namespace, MaxProjects)
		}
	}
	return keep(all), nil
}

func keep(ps []Project) []Project {
	out := ps[:0]
	for _, p := range ps {
		if !p.Archived && !p.EmptyRepo && p.ID != 0 {
			if p.DefaultBranch == "" {
				p.DefaultBranch = "main"
			}
			out = append(out, p)
		}
	}
	return out
}

// EnsureHook registers the product's webhook on a project, or updates the
// one it registered before (same URL), and returns its ID. The hook sends
// push and merge request events, verifies TLS, and carries the secret
// token the product checks on every delivery.
func EnsureHook(ctx context.Context, c *Client, project, hookURL, token string) (int64, error) {
	var hooks []struct {
		ID  int64  `json:"id"`
		URL string `json:"url"`
	}
	if err := c.Do(ctx, http.MethodGet, "/projects/"+P(project)+"/hooks?per_page=100", nil, &hooks); err != nil {
		return 0, err
	}
	body := map[string]any{"url": hookURL, "token": token, "push_events": true, "merge_requests_events": true,
		"enable_ssl_verification": true, "push_events_branch_filter": ""}
	for _, h := range hooks {
		if h.URL == hookURL {
			if err := c.Do(ctx, http.MethodPut, fmt.Sprintf("/projects/%s/hooks/%d", P(project), h.ID), body, nil); err != nil {
				return 0, err
			}
			return h.ID, nil
		}
	}
	var made struct {
		ID int64 `json:"id"`
	}
	if err := c.Do(ctx, http.MethodPost, "/projects/"+P(project)+"/hooks", body, &made); err != nil {
		return 0, err
	}
	return made.ID, nil
}

// TokenExpiry reads the token's own expiry date, if the instance says.
// Group and project access tokens belong to bot users, so the personal
// access token endpoint answers for them too.
func TokenExpiry(ctx context.Context, c *Client) (*time.Time, []string, error) {
	var t struct {
		ExpiresAt string   `json:"expires_at"`
		Scopes    []string `json:"scopes"`
		Revoked   bool     `json:"revoked"`
		Active    bool     `json:"active"`
	}
	if err := c.Do(ctx, http.MethodGet, "/personal_access_tokens/self", nil, &t); err != nil {
		if IsStatus(err, http.StatusNotFound) || IsStatus(err, http.StatusForbidden) {
			return nil, nil, nil // an OAuth token, or an instance that does not say
		}
		return nil, nil, err
	}
	if t.Revoked {
		return nil, t.Scopes, fmt.Errorf("gitlab: the token is revoked")
	}
	if t.ExpiresAt == "" {
		return nil, t.Scopes, nil
	}
	d, err := time.Parse("2006-01-02", t.ExpiresAt)
	if err != nil {
		return nil, t.Scopes, nil
	}
	return &d, t.Scopes, nil
}

// Event is the part of a push or merge request event the product reads.
type Event struct {
	Kind    string `json:"object_kind"` // push, merge_request
	Ref     string `json:"ref"`
	After   string `json:"after"`
	Project struct {
		ID            int64  `json:"id"`
		Path          string `json:"path_with_namespace"`
		DefaultBranch string `json:"default_branch"`
		WebURL        string `json:"web_url"`
	} `json:"project"`
	MR struct {
		IID          int    `json:"iid"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		State        string `json:"state"`
		Action       string `json:"action"`
		MergeCommit  string `json:"merge_commit_sha"`
	} `json:"object_attributes"`
}

// ParseEvent reads an event body.
func ParseEvent(body []byte) (Event, error) {
	var e Event
	if err := json.Unmarshal(body, &e); err != nil {
		return e, fmt.Errorf("gitlab: event: %w", err)
	}
	if e.Kind != "push" && e.Kind != "merge_request" {
		return e, nil // other events are acknowledged and ignored
	}
	if e.Project.ID == 0 {
		return e, fmt.Errorf("gitlab: event without a project")
	}
	return e, nil
}

// DeliveryID is the stable identity of a delivery across GitLab's retries:
// the Standard Webhooks id when the hook signs, else the event UUID.
func DeliveryID(h http.Header) string {
	if id := strings.TrimSpace(h.Get("Webhook-Id")); id != "" {
		return "wh:" + id
	}
	if id := strings.TrimSpace(h.Get("X-Gitlab-Event-UUID")); id != "" {
		return "uuid:" + id
	}
	return ""
}
