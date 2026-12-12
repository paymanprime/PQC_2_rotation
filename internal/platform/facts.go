package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// A fact is a version a person tells us because the repository does not
// say it: the one command an assisted finding carries settles it.
type factSpec struct {
	Key      string
	Question string
	Example  string
	parse    func(string) (string, bool)
}

var facts = map[string]factSpec{
	"openssl": {"openssl", "Which OpenSSL does nginx run with on the hosts that load this file?", "OpenSSL 3.5.1",
		func(s string) (string, bool) {
			v := kex.ParseOpenSSL(s)
			return v.String(), v.Known
		}},
	"openssh": {"openssh", "Which OpenSSH version is the server that reads this file?", "OpenSSH_9.6p1",
		func(s string) (string, bool) {
			v := kex.ParseOpenSSH(s)
			return fmt.Sprintf("%d.%d", v.Major, v.Minor), v.Known
		}},
	"go": {"go", "Which Go toolchain builds this code (go version in the build image)?", "go version go1.25.4 linux/amd64",
		func(s string) (string, bool) {
			v := kex.ParseGoVersion(s)
			return fmt.Sprintf("%d.%d", v[0], v[1]), v[0] != 0
		}},
}

// factFor names the fact that settles a finding of a client: the version
// its change depends on. ingress-nginx has none, since the OpenSSL inside
// the controller image is not a property of the repository.
func factFor(client string) (factSpec, bool) {
	switch {
	case client == "nginx":
		return facts["openssl"], true
	case client == "sshd":
		return facts["openssh"], true
	case strings.HasPrefix(client, "go-"):
		return facts["go"], true
	}
	return factSpec{}, false
}

// ErrAnswer is a refused answer; the message says why.
var ErrAnswer = errors.New("answer refused")

// Answer records a person's answer for the repository a finding is in and
// queues a scan of it, which reads the answer. It returns the normalised
// value stored.
func (p *Platform) Answer(ctx context.Context, tenant, finding, value, login string) (string, error) {
	f, err := p.DB.FindingByID(ctx, tenant, finding)
	if err != nil {
		return "", err
	}
	spec, ok := factFor(f.Client)
	if f.Source != "repo" || !ok {
		return "", fmt.Errorf("%w: this finding needs no answer", ErrAnswer)
	}
	if len(value) > 200 {
		return "", fmt.Errorf("%w: too long", ErrAnswer)
	}
	norm, ok := spec.parse(value)
	if !ok {
		return "", fmt.Errorf("%w: %q does not name a version; paste the output, for example %q", ErrAnswer, value, spec.Example)
	}
	repo, live, err := p.DB.RepoByID(ctx, tenant, f.RepoID)
	if err != nil {
		return "", err
	}
	if !live {
		return "", fmt.Errorf("%w: the repository is no longer installed", ErrAnswer)
	}
	if err := p.DB.SetFact(ctx, tenant, repo.ID, spec.Key, norm, login, p.now()); err != nil {
		return "", err
	}
	owner, name, _ := strings.Cut(repo.FullName, "/")
	_, err = p.DB.Enqueue(ctx, tenant, "scan.repo", fmt.Sprintf("%d/answer/%s=%s/%d", repo.ID, spec.Key, norm, p.now().UnixNano()),
		scanPayload{Installation: repo.Installation, RepoID: repo.ID, Owner: owner, Repo: name, Ref: "HEAD"})
	return norm, err
}

// ScanNow queues a scan of an AWS connection outside the daily chain.
func (p *Platform) ScanNow(ctx context.Context, tenant, connection string) error {
	c, err := p.DB.AWSConnectionByID(ctx, tenant, connection)
	if err != nil {
		return err
	}
	if c.Removed {
		return store.ErrNotFound
	}
	_, err = p.DB.Enqueue(ctx, tenant, "scan.cloud", fmt.Sprintf("%s/now/%d", c.ID, p.now().Unix()/60), cloudPayload{Connection: c.ID})
	return err
}

// detail reads a finding's stored reason and check command.
func detail(f store.Finding) (reason, check string) {
	var d struct{ Reason, Check string }
	json.Unmarshal(f.Detail, &d)
	return d.Reason, d.Check
}
