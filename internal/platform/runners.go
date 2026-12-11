package platform

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/runner"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// RunnerStore is the runner endpoint's store on PostgreSQL: enrolment
// through the redemption function, runners and their current certificate
// under the tenant's row-level security, and runner jobs in the job table.
type RunnerStore struct {
	DB    *store.DB
	Lease time.Duration // how long a runner holds a job before another may take it; 2 minutes
}

var _ runner.Store = RunnerStore{}

func (s RunnerStore) Redeem(ctx context.Context, hash []byte) (string, error) {
	t, err := s.DB.RedeemEnrolment(ctx, hash)
	if errors.Is(err, store.ErrToken) {
		return "", runner.ErrToken
	}
	return t, err
}

func (s RunnerStore) Enrolled(ctx context.Context, tenant, id, serial string, notAfter time.Time) error {
	return s.DB.RunnerEnrolled(ctx, tenant, id, serial, notAfter)
}

func (s RunnerStore) Current(ctx context.Context, tenant, id, serial string) (bool, error) {
	return s.DB.RunnerCurrent(ctx, tenant, id, serial)
}

func (s RunnerStore) Hello(ctx context.Context, tenant, id string, h runner.Hello) error {
	b, _ := json.Marshal(h.Allow)
	return s.DB.RunnerHello(ctx, tenant, id, h.Version, b)
}

func (s RunnerStore) Next(ctx context.Context, tenant, id string) (*runner.Job, error) {
	lease := s.Lease
	if lease == 0 {
		lease = 2 * time.Minute
	}
	jid, payload, err := s.DB.ClaimRunnerJob(ctx, tenant, id, lease)
	if err != nil || jid == 0 {
		return nil, err
	}
	var j runner.Job
	if err := json.Unmarshal(payload, &j); err != nil {
		return nil, err
	}
	j.ID = strconv.FormatInt(jid, 10)
	return &j, nil
}

func (s RunnerStore) Complete(ctx context.Context, tenant, id string, res runner.Result) (bool, error) {
	jid, err := strconv.ParseInt(res.JobID, 10, 64)
	if err != nil {
		return false, nil
	}
	b, _ := json.Marshal(res)
	return s.DB.CompleteRunnerJob(ctx, tenant, id, jid, b)
}

// RunnerJob queues a job for the tenant's runners (one runner if j.Runner
// is set); key makes it idempotent.
func (p *Platform) RunnerJob(ctx context.Context, tenant, key string, j runner.Job) (int64, error) {
	j.ID = ""
	return p.DB.EnqueueRunnerJob(ctx, tenant, j.Runner, key, j)
}

// RunnerResult returns a runner job's result once it is done.
func (p *Platform) RunnerResult(ctx context.Context, tenant string, id int64) (*runner.Result, bool, error) {
	raw, done, err := p.DB.RunnerJobResult(ctx, tenant, id)
	if err != nil || !done {
		return nil, done, err
	}
	var r runner.Result
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, true, err
	}
	return &r, true, nil
}

// RunnerCA returns the runner CA certificate for a CA key, self-signing
// and storing it the first time. A stored certificate for another key
// stops the service: changing the CA is a release step, since every
// runner's chart names the certificate it trusts.
func RunnerCA(ctx context.Context, db *store.DB, key crypto.Signer, keyID string, now time.Time) (*x509.Certificate, error) {
	id, der, err := db.RunnerCA(ctx)
	if err != nil {
		return nil, err
	}
	if der == nil {
		c, err := runner.NewCA(key, "Rotation Autopilot runner CA", now)
		if err != nil {
			return nil, err
		}
		if id, der, err = db.SetRunnerCA(ctx, keyID, c.Raw); err != nil {
			return nil, err
		}
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	want, _ := x509.MarshalPKIXPublicKey(key.Public())
	have, _ := x509.MarshalPKIXPublicKey(c.PublicKey)
	if !bytes.Equal(want, have) {
		return nil, fmt.Errorf("the stored runner CA (key %s) is not for key %s", id, keyID)
	}
	return c, nil
}
