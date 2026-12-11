package awssig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Provider returns credentials that are valid now.
type Provider interface {
	Get(ctx context.Context) (Credentials, error)
}

// FromEnvironment picks the provider the environment offers: the ECS task
// role (AWS_CONTAINER_CREDENTIALS_RELATIVE_URI, set by ECS for tasks with a
// task role), or static keys (AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY,
// for local runs).
func FromEnvironment(getenv func(string) string) (Provider, error) {
	if rel := getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); rel != "" {
		if !strings.HasPrefix(rel, "/") {
			return nil, errors.New("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI must be a path")
		}
		return &Container{HTTP: &http.Client{Timeout: 5 * time.Second}, URL: "http://169.254.170.2" + rel}, nil
	}
	if id, secret := getenv("AWS_ACCESS_KEY_ID"), getenv("AWS_SECRET_ACCESS_KEY"); id != "" && secret != "" {
		return Static{AccessKeyID: id, SecretAccessKey: secret, SessionToken: getenv("AWS_SESSION_TOKEN")}, nil
	}
	return nil, errors.New("no AWS credentials: run with an ECS task role, or set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
}

// Static credentials.
type Static Credentials

func (s Static) Get(context.Context) (Credentials, error) { return Credentials(s), nil }

// Container reads the ECS task role's credentials from the container
// credentials endpoint and refreshes them five minutes before they expire.
type Container struct {
	HTTP *http.Client
	URL  string // http://169.254.170.2 + AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
	Now  func() time.Time

	mu  sync.Mutex
	cur Credentials
}

func (p *Container) Get(ctx context.Context) (Credentials, error) {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cur.AccessKeyID != "" && p.cur.Expires.Sub(now()) > 5*time.Minute {
		return p.cur, nil
	}
	req, err := http.NewRequestWithContext(ctx, "GET", p.URL, nil)
	if err != nil {
		return Credentials{}, err
	}
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return Credentials{}, err
	}
	defer resp.Body.Close()
	var r struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string
		Token           string
		Expiration      time.Time
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&r) != nil || r.AccessKeyID == "" {
		return Credentials{}, fmt.Errorf("container credentials: HTTP %d", resp.StatusCode)
	}
	p.cur = Credentials{r.AccessKeyID, r.SecretAccessKey, r.Token, r.Expiration}
	return p.cur, nil
}
