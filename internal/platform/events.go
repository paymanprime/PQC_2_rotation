// Package platform is the app beta: webhook events become jobs; workers
// scan repositories in the sandbox and open pull requests; the board shows
// each tenant its deadline queue and lets a person ask for a pull request.
package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// Sandbox runs a scan in isolation. Production starts a one-off Fargate
// task in subnets with no route out, passing the archive and the result
// through short-lived storage links; tests run it in process.
type Sandbox interface {
	Scan(ctx context.Context, archive []byte, in scanjob.Input) (scanjob.Result, error)
}

type InProcess struct{}

func (InProcess) Scan(_ context.Context, a []byte, in scanjob.Input) (scanjob.Result, error) {
	return scanjob.Run(bytes.NewReader(a), in)
}

// Blobs keeps the new contents of changed files between the scan and the
// pull request (S3 with a one-day lifecycle in production). The database
// keeps only hashes and redacted diffs.
type Blobs interface {
	Put(ctx context.Context, key string, b []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
}

type MemBlobs struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (m *MemBlobs) Put(_ context.Context, k string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[string][]byte{}
	}
	m.m[k] = append([]byte(nil), b...)
	return nil
}

func (m *MemBlobs) Get(_ context.Context, k string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.m[k]
	if !ok {
		return nil, fmt.Errorf("blob %s: not found", k)
	}
	return b, nil
}

type Platform struct {
	DB      *store.DB
	Broker  *ghapp.Broker
	Sandbox Sandbox
	Blobs   Blobs
	Log     *slog.Logger
	Now     func() time.Time
	Margin  time.Duration
	Archive int64 // largest archive accepted, bytes
	AWS     *awsconn.Client
	Scanner string // ARN of our role that assumes customer roles, named in their trust policy
}

func (p *Platform) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Receiver wires the webhook endpoint to the store and the job queue.
func (p *Platform) Receiver(secrets [][]byte) *ghapp.Receiver {
	return &ghapp.Receiver{Secrets: secrets, MaxBody: 25 << 20,
		FirstSeen: func(ctx context.Context, d string) (bool, error) { return p.DB.FirstDelivery(ctx, d, "") },
		Enqueue:   p.OnEvent}
}

type scanPayload struct {
	Installation int64  `json:"installation"`
	RepoID       int64  `json:"repo_id"`
	Owner        string `json:"owner"`
	Repo         string `json:"repo"`
	Ref          string `json:"ref"`
}

// OnEvent turns one verified delivery into state changes and jobs. It is
// idempotent: every job has a key, and a delivery seen twice is dropped
// before it gets here.
func (p *Platform) OnEvent(ctx context.Context, e ghapp.Event) error {
	switch e.Name {
	case "installation":
		var ev ghapp.InstallationEvent
		if err := json.Unmarshal(e.Body, &ev); err != nil {
			return err
		}
		switch ev.Action {
		case "created", "unsuspend", "new_permissions_accepted":
			t, err := p.DB.RegisterInstallation(ctx, ev.Installation.ID, ev.Installation.Account.Login, ev.Installation.Account.ID)
			if err != nil {
				return err
			}
			return p.addRepos(ctx, t, ev.Installation, ev.Repositories)
		case "deleted":
			t, err := p.DB.InstallationTenant(ctx, ev.Installation.ID)
			if err != nil {
				return nil
			}
			// Data is deleted after 30 days unless the app is installed again.
			_, err = p.DB.Enqueue(ctx, t, "tenant.purge", fmt.Sprintf("%d/%s", ev.Installation.ID, e.Delivery), map[string]any{"installation": ev.Installation.ID})
			return err
		}
	case "installation_repositories":
		var ev ghapp.InstallationReposEvent
		if err := json.Unmarshal(e.Body, &ev); err != nil {
			return err
		}
		t, err := p.DB.InstallationTenant(ctx, ev.Installation.ID)
		if err != nil {
			return err
		}
		return p.addRepos(ctx, t, ev.Installation, ev.Added)
	case "push":
		var ev ghapp.PushEvent
		if err := json.Unmarshal(e.Body, &ev); err != nil {
			return err
		}
		if ev.Ref != "refs/heads/"+ev.Repository.DefaultBranch || ev.After == strings.Repeat("0", 40) {
			return nil // only the default branch is scanned
		}
		t, err := p.DB.InstallationTenant(ctx, ev.Installation.ID)
		if err != nil {
			return err
		}
		owner, name, _ := strings.Cut(ev.Repository.FullName, "/")
		_, err = p.DB.Enqueue(ctx, t, "scan.repo", fmt.Sprintf("%d/%s", ev.Repository.ID, ev.After),
			scanPayload{ev.Installation.ID, ev.Repository.ID, owner, name, ev.After})
		return err
	case "pull_request":
		var ev ghapp.PullRequestEvent
		if err := json.Unmarshal(e.Body, &ev); err != nil {
			return err
		}
		if ev.Action != "closed" || !ev.PullRequest.Merged || !strings.HasPrefix(ev.PullRequest.Head.Ref, "autopilot/") {
			return nil
		}
		t, err := p.DB.InstallationTenant(ctx, ev.Installation.ID)
		if err != nil {
			return err
		}
		id, err := p.DB.ChangeMerged(ctx, t, ev.PullRequest.Head.Ref)
		if err != nil {
			return nil
		}
		// After merge: the customer deploys; the platform re-probes and closes the evidence record.
		_, err = p.DB.Enqueue(ctx, t, "evidence.close", id, map[string]string{"change": id, "merge": ev.PullRequest.MergeCommitSHA})
		return err
	}
	return nil
}

func (p *Platform) addRepos(ctx context.Context, tenant string, inst ghapp.Installation, repos []ghapp.Repository) error {
	var rs []store.Repo
	for _, r := range repos {
		rs = append(rs, store.Repo{ID: r.ID, Installation: inst.ID, FullName: r.FullName, DefaultBranch: "main"})
	}
	if err := p.DB.UpsertRepos(ctx, tenant, rs); err != nil {
		return err
	}
	for _, r := range repos {
		owner, name, _ := strings.Cut(r.FullName, "/")
		// The first scan reads the default branch as it is now.
		if _, err := p.DB.Enqueue(ctx, tenant, "scan.repo", fmt.Sprintf("%d/initial", r.ID),
			scanPayload{inst.ID, r.ID, owner, name, "HEAD"}); err != nil {
			return err
		}
	}
	return nil
}

var _ = io.EOF
