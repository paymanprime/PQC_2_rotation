// Package gitlab is the GitLab connector (S5.2): the REST API v4 client,
// webhook verification, archive download for the scan sandbox, and the
// change flow that mirrors the GitHub one: a commit on the product's own
// branch, a merge request, and a commit status. It never pushes to the
// default branch, never edits CI configuration, never merges, and leaves a
// branch alone once a person has committed to it.
package gitlab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Client talks to one GitLab instance (gitlab.com or self-managed).
type Client struct {
	Base string // https://gitlab.example.com/api/v4
	HTTP *http.Client
	// Token returns the credential and its kind: "bearer" for an OAuth
	// access token, "private" for a group or project access token.
	Token     func(ctx context.Context) (token, kind string, err error)
	UserAgent string
	MaxWait   time.Duration
	Sleep     func(time.Duration)
	mutate    sync.Mutex
}

type APIError struct {
	Status       int
	Method, Path string
	Message      string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("gitlab: %s %s: %d %s", e.Method, e.Path, e.Status, e.Message)
}

func IsStatus(err error, status int) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == status
}

var ErrRateLimited = errors.New("gitlab: rate limited")

// P escapes a project path ("group/sub/project") or passes a numeric ID.
func P(project string) string { return url.PathEscape(project) }

func (c *Client) send(ctx context.Context, method, p string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Base+p, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	tok, kind, err := c.Token(ctx)
	if err != nil {
		return nil, err
	}
	switch kind {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+tok)
	case "private":
		req.Header.Set("PRIVATE-TOKEN", tok)
	default:
		return nil, fmt.Errorf("gitlab: unknown token kind %q", kind)
	}
	req.Header.Set("User-Agent", c.UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.HTTP.Do(req)
}

// Do sends a JSON request and decodes a JSON answer. On 429 it waits for
// Retry-After (or the RateLimit-Reset time) up to MaxWait, three times.
func (c *Client) Do(ctx context.Context, method, p string, in, out any) error {
	if method != http.MethodGet {
		c.mutate.Lock()
		defer c.mutate.Unlock()
	}
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	for attempt := 0; ; attempt++ {
		resp, err := c.send(ctx, method, p, body)
		if err != nil {
			return err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if resp.StatusCode < 300 {
			if out != nil && len(data) > 0 {
				return json.Unmarshal(data, out)
			}
			return nil
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			wait := time.Minute
			if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
				wait = time.Duration(n) * time.Second
			} else if t, err := strconv.ParseInt(resp.Header.Get("RateLimit-Reset"), 10, 64); err == nil {
				wait = max(time.Until(time.Unix(t, 0)), 0) + time.Second
			}
			if attempt >= 3 || wait > c.MaxWait {
				return fmt.Errorf("%w (asked to wait %s)", ErrRateLimited, wait)
			}
			if c.Sleep != nil {
				c.Sleep(wait)
			} else {
				time.Sleep(wait)
			}
			continue
		}
		var msg struct {
			Message any    `json:"message"`
			Error   string `json:"error"`
		}
		json.Unmarshal(data, &msg)
		m := msg.Error
		if msg.Message != nil {
			m = fmt.Sprint(msg.Message)
		}
		return &APIError{Status: resp.StatusCode, Method: method, Path: p, Message: m}
	}
}

// Archive streams the repository at a commit as tar.gz for the sandboxed
// fetcher, refusing anything over limit bytes.
func (c *Client) Archive(ctx context.Context, project, sha string, limit int64) (io.ReadCloser, error) {
	resp, err := c.send(ctx, http.MethodGet, "/projects/"+P(project)+"/repository/archive.tar.gz?sha="+url.QueryEscape(sha), nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, &APIError{Status: resp.StatusCode, Method: "GET", Path: "archive"}
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}, nil
}

// --- the change flow ------------------------------------------------------

type FileChange struct {
	Path         string
	Before       string
	BeforeSHA256 string
	After        string
}

// Status is the commit status posted with the change.
type Status struct {
	Name        string // "Rotation Autopilot verification"
	State       string // pending, running, success, failed, canceled
	Description string
	TargetURL   string
}

type ChangeRequest struct {
	Project       string // "group/project" or numeric ID
	Branch        string // autopilot/<change id>
	Title, Body   string
	CommitMessage string
	Files         []FileChange
	Status        *Status
	PriorCommit   string // the commit this product last put on Branch
}

type Opened struct {
	Branch    string
	BaseSHA   string
	CommitSHA string
	MR        int // the merge request's iid
	MRCreated bool
}

var (
	ErrStale = errors.New("the default branch has changed under the change: re-plan")
	ErrCI    = errors.New("changes to CI configuration are never proposed")
	ErrHuman = errors.New("the branch has commits the product did not make: left alone")
)

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// OpenChange proposes one change. A retry with the same request repeats no
// step that took effect.
func OpenChange(ctx context.Context, c *Client, req ChangeRequest) (Opened, error) {
	out := Opened{Branch: req.Branch}
	proj := "/projects/" + P(req.Project)
	var meta struct {
		DefaultBranch string `json:"default_branch"`
		CIConfigPath  string `json:"ci_config_path"`
	}
	if err := c.Do(ctx, http.MethodGet, proj, nil, &meta); err != nil {
		return out, err
	}
	if req.Branch == "" || req.Branch == meta.DefaultBranch || !strings.HasPrefix(req.Branch, "autopilot/") {
		return out, fmt.Errorf("refusing branch %q", req.Branch)
	}
	ciPath := meta.CIConfigPath
	if ciPath == "" {
		ciPath = ".gitlab-ci.yml"
	}
	var def struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := c.Do(ctx, http.MethodGet, proj+"/repository/branches/"+url.PathEscape(meta.DefaultBranch), nil, &def); err != nil {
		return out, err
	}
	out.BaseSHA = def.Commit.ID

	type action struct {
		Action   string `json:"action"`
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	var actions []action
	for _, f := range req.Files {
		clean := path.Clean(f.Path)
		if clean != f.Path || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") {
			return out, fmt.Errorf("bad path %q", f.Path)
		}
		if clean == ciPath || clean == ".gitlab-ci.yml" || strings.HasPrefix(clean, ".gitlab/ci/") {
			return out, ErrCI
		}
		var cur struct {
			Content string `json:"content"`
		}
		if err := c.Do(ctx, http.MethodGet, proj+"/repository/files/"+url.PathEscape(clean)+"?ref="+url.QueryEscape(out.BaseSHA), nil, &cur); err != nil {
			return out, err
		}
		raw, err := base64.StdEncoding.DecodeString(cur.Content)
		if err != nil {
			return out, err
		}
		want := f.BeforeSHA256
		if f.Before != "" || want == "" {
			want = sum(f.Before)
		}
		if sum(string(raw)) != want {
			return out, ErrStale
		}
		actions = append(actions, action{Action: "update", FilePath: clean, Content: base64.StdEncoding.EncodeToString([]byte(f.After)), Encoding: "base64"})
	}

	// The branch: create it from the base commit, or, if this product made
	// its last commit, rebuild it on the current base.
	var br struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	exists := true
	if err := c.Do(ctx, http.MethodGet, proj+"/repository/branches/"+url.PathEscape(req.Branch), nil, &br); err != nil {
		if !IsStatus(err, http.StatusNotFound) {
			return out, err
		}
		exists = false
	}
	commit := map[string]any{"branch": req.Branch, "commit_message": req.CommitMessage, "actions": actions, "start_sha": out.BaseSHA}
	switch {
	case !exists:
	case br.Commit.ID != req.PriorCommit || req.PriorCommit == "":
		return out, ErrHuman
	default:
		var parent struct {
			ParentIDs []string `json:"parent_ids"`
		}
		if err := c.Do(ctx, http.MethodGet, proj+"/repository/commits/"+br.Commit.ID, nil, &parent); err != nil {
			return out, err
		}
		same := len(parent.ParentIDs) == 1 && parent.ParentIDs[0] == out.BaseSHA
		for _, f := range req.Files {
			if !same {
				break
			}
			var cur struct {
				Content string `json:"content"`
			}
			if err := c.Do(ctx, http.MethodGet, proj+"/repository/files/"+url.PathEscape(f.Path)+"?ref="+url.QueryEscape(br.Commit.ID), nil, &cur); err != nil {
				return out, err
			}
			raw, _ := base64.StdEncoding.DecodeString(cur.Content)
			same = string(raw) == f.After
		}
		if same {
			out.CommitSHA = br.Commit.ID // the branch already holds this change on the current base
		} else {
			commit["force"] = true // rebuild the product's branch on the current base
		}
	}
	if out.CommitSHA == "" {
		var made struct {
			ID string `json:"id"`
		}
		if err := c.Do(ctx, http.MethodPost, proj+"/repository/commits", commit, &made); err != nil {
			return out, err
		}
		out.CommitSHA = made.ID
	}

	var mrs []struct {
		IID int `json:"iid"`
	}
	if err := c.Do(ctx, http.MethodGet, proj+"/merge_requests?state=opened&source_branch="+url.QueryEscape(req.Branch), nil, &mrs); err != nil {
		return out, err
	}
	if len(mrs) > 0 {
		out.MR = mrs[0].IID
	} else {
		var mr struct {
			IID int `json:"iid"`
		}
		body := map[string]any{"source_branch": req.Branch, "target_branch": meta.DefaultBranch, "title": req.Title,
			"description": req.Body, "remove_source_branch": true}
		if err := c.Do(ctx, http.MethodPost, proj+"/merge_requests", body, &mr); err != nil {
			return out, err
		}
		out.MR, out.MRCreated = mr.IID, true
	}
	if s := req.Status; s != nil {
		d := s.Description
		if len(d) > 255 {
			d = d[:252] + "..."
		}
		body := map[string]any{"state": s.State, "name": s.Name, "description": d}
		if s.TargetURL != "" {
			body["target_url"] = s.TargetURL
		}
		if err := c.Do(ctx, http.MethodPost, proj+"/statuses/"+out.CommitSHA, body, nil); err != nil {
			return out, err
		}
	}
	return out, nil
}
