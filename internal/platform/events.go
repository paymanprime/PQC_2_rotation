// Package platform is the app beta: webhook events become jobs; workers
// scan repositories in the sandbox and open pull requests; the board shows
// each tenant its deadline queue and lets a person ask for a pull request.
package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/cmk"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/region"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/seal"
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
	Prober  Prober // the post-merge check; nil leaves evidence open with the offline checks only
	Labs    Labs   // lab runs that stand behind key-exchange templates
	// Stage 4.
	Heads   *HeadSigner // the evidence head keys; the worker only
	Exports ExportStore // the evidence bucket
	Planner *Gateways   // the model providers; nil when none is configured
	// Stage 5.
	Seal       *seal.Keys                               // data keys: GitLab tokens and identity-provider secrets are stored sealed
	BaseURL    string                                   // this region's public URL; the GitLab webhooks the worker registers point here
	GitLabHTTP func(caPEM string) (*http.Client, error) // nil: GuardedHTTP
	Region     region.Deployment                        // this region and, when there are others, their hosts
	Peers      *Peers                                   // tells the other regions' directories what this one records
	// Stage 6.
	Keyring *cmk.Keyring    // customer-managed keys; the worker only
	Buckets CustomerBuckets // writes audit exports into customers' buckets
}

// Schedules. Recurring work is a chain of jobs, each queuing the next.
const (
	PurgeAfter      = 30 * 24 * time.Hour // data kept after the App is uninstalled
	CloudEvery      = 24 * time.Hour      // AWS connections are scanned again daily
	FirstProbeAfter = time.Hour           // time to deploy after a merge
	ProbeEvery      = 24 * time.Hour
	ProbeLimit      = 15 // the first probe and fourteen daily ones
)

// Kinds are the job kinds the worker runs.
var Kinds = []string{"scan.repo", "scan.cloud", "pr.open", "evidence.close", "probe.endpoint", "tenant.purge",
	"canary.window", "rotation.stage", "deploykey.replace",
	"evidence.sign", "evidence.export", "pki.step", "planner.plan",
	"gitlab.connect", "gitlab.scan", "mr.open", "resign.matrix", "region.redeliver",
	"audit.export", "cmk.rewrap", "datakeys.plan"}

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
	// Stage 5: a GitLab project (RepoID is GitLab's project ID, Repo its
	// path with namespace).
	Source     string `json:"source,omitempty"`
	Connection string `json:"connection,omitempty"`
	Web        string `json:"web,omitempty"`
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
			if err := p.recordRegion(ctx, t, ev.Installation.ID); err != nil {
				return err
			}
			if ev.Action == "unsuspend" {
				if err := p.DB.SetSuspended(ctx, t, ev.Installation.ID, false, p.now()); err != nil {
					return err
				}
			}
			// The unsuspend and new-permissions events list no repositories;
			// the ones we have are scanned again, since we were blind meanwhile.
			repos := ev.Repositories
			if ev.Action != "created" {
				return p.rescanAll(ctx, t, ev.Installation.ID, e.Delivery)
			}
			return p.addRepos(ctx, t, ev.Installation, repos)
		case "suspend":
			t, err := p.DB.InstallationTenant(ctx, ev.Installation.ID)
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			return p.DB.SetSuspended(ctx, t, ev.Installation.ID, true, p.now())
		case "deleted":
			t, err := p.DB.InstallationTenant(ctx, ev.Installation.ID)
			if errors.Is(err, store.ErrNotFound) {
				return nil // never registered, or already deleted
			}
			if err != nil {
				return err
			}
			if err := p.DB.MarkDeleted(ctx, t, ev.Installation.ID, p.now()); err != nil {
				return err
			}
			// Data is deleted after 30 days unless the App is installed again.
			_, err = p.DB.EnqueueAfter(ctx, t, "tenant.purge", fmt.Sprintf("%d/%s", ev.Installation.ID, e.Delivery),
				map[string]any{"installation": ev.Installation.ID}, PurgeAfter)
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
		if len(ev.Removed) > 0 {
			var ids []int64
			for _, r := range ev.Removed {
				ids = append(ids, r.ID)
			}
			if err := p.DB.RemoveRepos(ctx, t, ids, p.now()); err != nil {
				return err
			}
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
		if err := p.DB.SetDefaultBranch(ctx, t, ev.Repository.ID, ev.Repository.DefaultBranch); err != nil {
			return err
		}
		owner, name, _ := strings.Cut(ev.Repository.FullName, "/")
		_, err = p.DB.Enqueue(ctx, t, "scan.repo", fmt.Sprintf("%d/%s", ev.Repository.ID, ev.After),
			scanPayload{Installation: ev.Installation.ID, RepoID: ev.Repository.ID, Owner: owner, Repo: name, Ref: ev.After})
		return err
	case "pull_request":
		var ev ghapp.PullRequestEvent
		if err := json.Unmarshal(e.Body, &ev); err != nil {
			return err
		}
		if ev.Action != "closed" || !strings.HasPrefix(ev.PullRequest.Head.Ref, "autopilot/") {
			return nil
		}
		t, err := p.DB.InstallationTenant(ctx, ev.Installation.ID)
		if err != nil {
			return err
		}
		if strings.HasPrefix(ev.PullRequest.Head.Ref, "autopilot/rotation-") {
			return p.rotationMerged(ctx, t, ev.PullRequest.Head.Ref, ev.PullRequest.Merged)
		}
		if strings.HasPrefix(ev.PullRequest.Head.Ref, "autopilot/pki-") {
			return p.pkiMerged(ctx, t, ev.PullRequest.Head.Ref, ev.PullRequest.Merged)
		}
		if !ev.PullRequest.Merged {
			// Closed without merging: the finding stays on the queue and the
			// next scan offers the change again.
			if _, err := p.DB.ChangeClosed(ctx, t, ev.PullRequest.Head.Ref); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			return nil
		}
		id, err := p.DB.ChangeMerged(ctx, t, ev.PullRequest.Head.Ref)
		if errors.Is(err, store.ErrNotFound) {
			return nil // not ours, or already recorded
		}
		if err != nil {
			return err
		}
		// After merge: the customer deploys; the platform re-probes and closes the evidence record.
		_, err = p.DB.Enqueue(ctx, t, "evidence.close", id, evidencePayload{Change: id, Merge: ev.PullRequest.MergeCommitSHA,
			MergedAt: p.now().UTC(), PR: ev.PullRequest.Number})
		return err
	}
	return nil
}

// rescanAll queues a scan of every repository of an installation.
func (p *Platform) rescanAll(ctx context.Context, tenant string, installation int64, delivery string) error {
	repos, err := p.DB.Repos(ctx, tenant)
	if err != nil {
		return err
	}
	for _, r := range repos {
		if r.Installation != installation {
			continue
		}
		owner, name, _ := strings.Cut(r.FullName, "/")
		if _, err := p.DB.Enqueue(ctx, tenant, "scan.repo", fmt.Sprintf("%d/%s", r.ID, delivery),
			scanPayload{Installation: installation, RepoID: r.ID, Owner: owner, Repo: name, Ref: "HEAD"}); err != nil {
			return err
		}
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
			scanPayload{Installation: inst.ID, RepoID: r.ID, Owner: owner, Repo: name, Ref: "HEAD"}); err != nil {
			return err
		}
	}
	return nil
}
