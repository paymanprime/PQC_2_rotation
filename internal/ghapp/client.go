package ghapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// APIError is a non-2xx answer from GitHub.
type APIError struct {
	Status  int
	Method  string
	Path    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("github %s %s: %d %s", e.Method, e.Path, e.Status, e.Message)
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == status
}

// ErrRateLimited is returned when GitHub asks for a wait longer than the
// client is allowed to sleep; the job is retried later instead.
var ErrRateLimited = errors.New("github rate limit: retry later")

// Client is a REST client for one credential (an installation token or a
// user token). Mutating requests are sent one at a time, as GitHub asks of
// integrations to stay clear of its secondary rate limits.
// DefaultAPIVersion is the REST API version the App asks for. 2026-03-10
// removed fields the App does not read (merge_commit_sha in pull request
// objects, has_downloads and other old repository fields) and changed
// submodule entries in directory listings, which the App does not list;
// 2022-11-28 stays supported for at least 24 months from March 2026.
const DefaultAPIVersion = "2026-03-10"

type Client struct {
	Base       string // https://api.github.com
	APIVersion string // X-GitHub-Api-Version; DefaultAPIVersion when empty
	HTTP       *http.Client
	Auth       func(ctx context.Context) (string, error) // returns the bearer token
	UserAgent  string
	MaxWait    time.Duration       // longest sleep for a rate limit; beyond it, ErrRateLimited
	Sleep      func(time.Duration) // time.Sleep unless a test replaces it
	Now        func() time.Time    // time.Now unless a test replaces it
	mutate     sync.Mutex          // serialises POST, PATCH, PUT and DELETE
	mu         sync.Mutex          // guards Remaining
	Remaining  int                 // last x-ratelimit-remaining seen; -1 before any response
}

func (c *Client) sleep(d time.Duration) {
	if c.Sleep != nil {
		c.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Do sends one request with a JSON body (in may be nil) and decodes a JSON
// answer into out (may be nil). It waits and retries, at most three times,
// when GitHub signals a rate limit with Retry-After or an exhausted primary
// limit, provided the wait is within MaxWait.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	if method != http.MethodGet && method != http.MethodHead {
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
		resp, err := c.send(ctx, method, path, body)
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
		if wait, limited := c.rateWait(resp); limited {
			if attempt >= 3 || wait > c.MaxWait {
				return fmt.Errorf("%w (asked to wait %s)", ErrRateLimited, wait)
			}
			c.sleep(wait)
			continue
		}
		var msg struct {
			Message string `json:"message"`
		}
		json.Unmarshal(data, &msg)
		return &APIError{Status: resp.StatusCode, Method: method, Path: path, Message: msg.Message}
	}
}

func (c *Client) send(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	tok, err := c.Auth(ctx)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	v := c.APIVersion
	if v == "" {
		v = DefaultAPIVersion
	}
	req.Header.Set("X-GitHub-Api-Version", v)
	req.Header.Set("User-Agent", c.UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if v := resp.Header.Get("X-Ratelimit-Remaining"); v != "" {
		n, _ := strconv.Atoi(v)
		c.mu.Lock()
		c.Remaining = n
		c.mu.Unlock()
	}
	return resp, nil
}

// rateWait reads GitHub's rate-limit signals: Retry-After (secondary limits)
// or an exhausted primary limit with its reset time.
func (c *Client) rateWait(resp *http.Response) (time.Duration, bool) {
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
		return 0, false
	}
	if s := resp.Header.Get("Retry-After"); s != "" {
		n, err := strconv.Atoi(s)
		if err == nil && n >= 0 {
			return time.Duration(n) * time.Second, true
		}
	}
	if resp.Header.Get("X-Ratelimit-Remaining") == "0" {
		reset, err := strconv.ParseInt(resp.Header.Get("X-Ratelimit-Reset"), 10, 64)
		if err == nil {
			return max(time.Unix(reset, 0).Sub(c.now()), 0) + time.Second, true
		}
		return time.Minute, true
	}
	// A secondary limit without Retry-After: GitHub asks for at least a minute.
	if resp.StatusCode == http.StatusTooManyRequests || strings.Contains(strings.ToLower(resp.Header.Get("X-Github-Media-Type")), "secondary") {
		return time.Minute, true
	}
	return 0, false
}

// GetRaw performs a GET and returns the body stream, following redirects.
// Go's client drops the Authorization header when a redirect leaves the
// original host, so the token is not sent to codeload.github.com, whose
// URL carries its own short-lived credential.
func (c *Client) GetRaw(ctx context.Context, path string, limit int64) (io.ReadCloser, error) {
	resp, err := c.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, &APIError{Status: resp.StatusCode, Method: "GET", Path: path}
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}, nil
}
