package awsconn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

// ContainerCredentials reads the ECS task role's credentials from the
// container credentials endpoint and refreshes them five minutes before
// they expire. Only the worker's task definition has a task role.
type ContainerCredentials struct {
	HTTP *http.Client
	URL  string // http://169.254.170.2 + AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
	mu   sync.Mutex
	cur  Credentials
}

func FromECS() (*ContainerCredentials, error) {
	rel := os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
	if rel == "" {
		return nil, fmt.Errorf("no task role: AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is unset")
	}
	return &ContainerCredentials{HTTP: &http.Client{Timeout: 5 * time.Second}, URL: "http://169.254.170.2" + rel}, nil
}

func (p *ContainerCredentials) Get(ctx context.Context) (Credentials, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cur.AccessKeyID != "" && time.Until(p.cur.Expires) > 5*time.Minute {
		return p.cur, nil
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", p.URL, nil)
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
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&r) != nil || r.AccessKeyID == "" {
		return Credentials{}, fmt.Errorf("container credentials: %d", resp.StatusCode)
	}
	p.cur = Credentials{r.AccessKeyID, r.SecretAccessKey, r.Token, r.Expiration}
	return p.cur, nil
}
