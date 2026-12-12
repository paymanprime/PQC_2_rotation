package platform

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/deploykey"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/hostkey"
	"github.com/paymanprime/rotation_pqc/internal/runner"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/tokenkey"
)

// Rotations are rollouts whose stages are steps of a protocol: publish,
// wait, switch, wait, remove. Each stage has its own condition to go on,
// and the platform refuses a step whose condition does not hold. Stage
// changes reach the customer's repository as pull requests; the customer
// merges and deploys, and says so on the board.

// HostKeySpec names an SSH host-key rotation: the server's configuration
// in a repository, the HostKey lines involved, and where its log is read.
type HostKeySpec struct {
	Config  string `json:"config"`   // sshd_config's path in the repository
	OldKey  string `json:"old_key"`  // the HostKey path the rotation retires
	NewKey  string `json:"new_key"`  // the HostKey path it adds
	NewType string `json:"new_type"` // ssh-ed25519, ecdsa-sha2-nistp384, ssh-mldsa44-ed25519
	Runner  string `json:"runner"`
	Log     string `json:"log"` // sshd's log on the server, as the runner sees it (LogLevel INFO or more)
}

// TokenKeySpec names a token-signing key rotation. C, W, L and S are the
// four durations of the schedule theorem (Section 9.2 of the Stage 3
// report); the customer confirms C, which a verifier outside their
// repositories may exceed.
type TokenKeySpec struct {
	File       string        `json:"file"` // the key set (JWKS) in the repository
	OldKid     string        `json:"old_kid"`
	New        tokenkey.JWK  `json:"new"` // public only: the private key stays in the customer's key store
	CacheMax   time.Duration `json:"cache_max"`
	Switch     time.Duration `json:"switch_window"`
	TokenLife  time.Duration `json:"token_life"`
	Skew       time.Duration `json:"skew"`
	SignerFile string        `json:"signer_file,omitempty"` // optional: a file naming the signing kid, switched by pull request
}

// DeployKeySpec names a deploy-key replacement.
type DeployKeySpec struct {
	OldID    int64  `json:"old_id"`
	OldTitle string `json:"old_title"`
	ReadOnly bool   `json:"read_only"`
	NewPub   string `json:"new_pub"` // the public half; the private key never reaches us
	Title    string `json:"title"`
}

type rotationPlan struct {
	Repo   string `json:"repo"`
	Branch string `json:"branch,omitempty"` // the open stage's pull request
	PR     int    `json:"pr,omitempty"`
	PRs    []int  `json:"prs,omitempty"`
	Merged bool   `json:"merged,omitempty"` // the open stage's pull request is merged
	Note   string `json:"note,omitempty"`

	HostKey   *HostKeySpec       `json:"host_key,omitempty"`
	Stage1    *time.Time         `json:"stage1,omitempty"` // both keys offered from then on
	Lookback  time.Duration      `json:"lookback,omitempty"`
	Cursor    *runner.Cursor     `json:"cursor,omitempty"`
	Readiness *hostkey.Readiness `json:"readiness,omitempty"`
	Read      *time.Time         `json:"read,omitempty"` // the log's last read
	Forced    bool               `json:"forced,omitempty"`

	Token    *TokenKeySpec      `json:"token,omitempty"`
	Schedule *tokenkey.Schedule `json:"schedule,omitempty"`
	Switched *time.Time         `json:"switched,omitempty"`

	Deploy      *DeployKeySpec         `json:"deploy,omitempty"`
	Replacement *deploykey.Replacement `json:"replacement,omitempty"`
}

// RemoveAt is when the old token key may go: the schedule's t2, or later
// when the signers finished switching after t1 + W, since tokens signed
// with the old key were issued until then.
func (pl rotationPlan) RemoveAt() time.Time {
	if pl.Schedule == nil || pl.Token == nil {
		return time.Time{}
	}
	t := pl.Schedule.Remove
	if pl.Switched != nil {
		if late := pl.Switched.Add(pl.Token.TokenLife + pl.Token.Skew); late.After(t) {
			t = late
		}
	}
	return t
}

type rotationJob struct {
	Rotation string    `json:"rotation"`
	Op       string    `json:"op"` // open, read, collect; inventory, add, finish
	Stage    int       `json:"stage,omitempty"`
	N        int       `json:"n,omitempty"`
	Job      int64     `json:"job,omitempty"` // the runner job of a read
	Asked    time.Time `json:"asked,omitempty"`
	Try      int       `json:"try,omitempty"`
	Repo     int64     `json:"repo,omitempty"`
}

// HostKeyLookback is how far before stage 1 a client counts as known;
// RotationPoll is how often the server's log is read.
var (
	HostKeyLookback = 90 * 24 * time.Hour
	RotationPoll    = time.Hour
)

// ErrNotYet is a step refused because its condition does not hold.
var ErrNotYet = errors.New("not yet")

func (p *Platform) loadRotation(ctx context.Context, tenant, id string) (store.Rotation, rotationPlan, error) {
	var pl rotationPlan
	r, err := p.DB.RotationByID(ctx, tenant, id)
	if err != nil {
		return r, pl, err
	}
	err = json.Unmarshal(r.Plan, &pl)
	return r, pl, err
}

func (p *Platform) saveRotation(ctx context.Context, tenant string, r store.Rotation, pl rotationPlan, from int, by, text string) error {
	r.Plan, _ = json.Marshal(pl)
	var ev []store.RotationEvent
	if text != "" {
		ev = append(ev, store.RotationEvent{At: p.now().UTC(), By: by, Text: text})
	}
	return p.DB.UpdateRotation(ctx, tenant, r, from, ev...)
}

func (p *Platform) repoByName(ctx context.Context, tenant, full string) (store.Repo, error) {
	repos, err := p.DB.Repos(ctx, tenant)
	if err != nil {
		return store.Repo{}, err
	}
	for _, r := range repos {
		if r.FullName == full {
			return r, nil
		}
	}
	return store.Repo{}, fmt.Errorf("%s is not a repository the App can see", full)
}

// StartHostKeyRotation begins an SSH host-key rotation: the runner starts
// reading the server's log, to learn the clients of the last 90 days, and
// the pull request for stage 1 adds the new HostKey line.
func (p *Platform) StartHostKeyRotation(ctx context.Context, tenant, repo string, spec HostKeySpec, by string) (string, error) {
	rp, err := p.repoByName(ctx, tenant, repo)
	if err != nil {
		return "", err
	}
	switch {
	case spec.Config == "" || spec.OldKey == "" || spec.NewKey == "":
		return "", errors.New("name the sshd_config file, the HostKey to retire and the HostKey to add")
	case spec.OldKey == spec.NewKey:
		return "", errors.New("the new HostKey path must differ from the old one")
	case spec.Runner == "" || spec.Log == "":
		return "", errors.New("readiness needs a runner that reads the server's log: name it and the log's path")
	}
	if spec.NewType == "" {
		spec.NewType = hostkey.NewKeyType(0, 0, false, false)
	}
	pl := rotationPlan{Repo: repo, HostKey: &spec, Lookback: HostKeyLookback}
	b, _ := json.Marshal(pl)
	id, err := p.DB.NewRotation(ctx, tenant, "ssh-host-key", rp.ID, repo+" "+spec.Config+": "+spec.OldKey+" → "+spec.NewKey, b, by)
	if err != nil {
		return "", err
	}
	if _, err := p.DB.Enqueue(ctx, tenant, "rotation.stage", id+"/open/1", rotationJob{Rotation: id, Op: "open", Stage: 1}); err != nil {
		return "", err
	}
	_, err = p.DB.Enqueue(ctx, tenant, "rotation.stage", id+"/read/0", rotationJob{Rotation: id, Op: "read", N: 0})
	return id, err
}

// StartTokenKeyRotation begins a token-key rotation: stage 1 publishes the
// new public key beside the old in the key set.
func (p *Platform) StartTokenKeyRotation(ctx context.Context, tenant, repo string, spec TokenKeySpec, publicPEM, by string) (string, error) {
	rp, err := p.repoByName(ctx, tenant, repo)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode([]byte(publicPEM))
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return "", errors.New("paste the new key's public half as a PEM PUBLIC KEY block; the private key stays with you")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return "", fmt.Errorf("the public key does not parse: %v", err)
	}
	if spec.New.Kid == "" || spec.New.Kid == spec.OldKid {
		return "", errors.New("the new key needs its own key identifier (kid)")
	}
	spec.New, err = tokenkey.PublicJWK(pub, spec.New.Kid)
	if err != nil {
		return "", err
	}
	if spec.New.Kty == "RSA" && spec.New.Bits() < 2048 {
		return "", fmt.Errorf("the new key is RSA %d bits: use at least 2048, or an EC key", spec.New.Bits())
	}
	if spec.File == "" || spec.OldKid == "" || spec.CacheMax <= 0 || spec.Switch <= 0 || spec.TokenLife <= 0 || spec.Skew < 0 {
		return "", errors.New("name the key set file and the old kid, and give C, W and L (and S, which may be zero)")
	}
	pl := rotationPlan{Repo: repo, Token: &spec}
	if spec.New.Kty == "AKP" {
		// S4.8: an ML-DSA key is offered with what its tokens fit, and
		// with the risk of a verifier that throws on a key type it does
		// not know: the canary verifier first.
		n := tokenkey.TokenBytes(spec.New.Alg)
		var fits, not []string
		for _, c := range tokenkey.Carriers {
			if c.Fits(n) {
				fits = append(fits, c.Name)
			} else {
				not = append(not, c.Name)
			}
		}
		pl.Note = fmt.Sprintf("%s tokens are about %d bytes", spec.New.Alg, n)
		if len(fits) > 0 {
			pl.Note += "; they fit: " + strings.Join(fits, ", ")
		}
		if len(not) > 0 {
			pl.Note += "; too large for: " + strings.Join(not, ", ")
		}
		pl.Note += ". Some JOSE libraries reject a whole key set with a key type they do not know (AKP): publish to one verifier first and check that it still verifies the old key's tokens"
	}
	b, _ := json.Marshal(pl)
	id, err := p.DB.NewRotation(ctx, tenant, "token-key", rp.ID, repo+" "+spec.File+": "+spec.OldKid+" → "+spec.New.Kid, b, by)
	if err != nil {
		return "", err
	}
	_, err = p.DB.Enqueue(ctx, tenant, "rotation.stage", id+"/open/1", rotationJob{Rotation: id, Op: "open", Stage: 1})
	return id, err
}

// ConfirmRotation is the customer saying the open stage is deployed: for a
// host key, that the server offers both keys (readiness counts from now);
// for a token key, that the new key is published (t0 is now).
func (p *Platform) ConfirmRotation(ctx context.Context, tenant, id, by string) error {
	r, pl, err := p.loadRotation(ctx, tenant, id)
	if err != nil {
		return err
	}
	if r.State == "done" || r.State == "stopped" {
		return fmt.Errorf("%w: the rotation is %s", ErrNotYet, r.State)
	}
	now := p.now().UTC()
	switch {
	case r.Kind == "ssh-host-key" && r.Stage == 1:
		if !pl.Merged {
			return fmt.Errorf("%w: merge the stage 1 pull request and reload sshd first", ErrNotYet)
		}
		pl.Stage1 = &now
		r.Stage, r.State = 2, "running"
		// The hourly reads of the log, running since the rotation began,
		// now also compute readiness.
		return p.saveRotation(ctx, tenant, r, pl, 1, by, "both keys offered; readiness counts sessions from now")
	case r.Kind == "token-key" && r.Stage == 1:
		if !pl.Merged {
			return fmt.Errorf("%w: merge the stage 1 pull request and deploy the key set first", ErrNotYet)
		}
		s := tokenkey.Plan(now, pl.Token.CacheMax, pl.Token.Switch, pl.Token.TokenLife, pl.Token.Skew)
		pl.Schedule = &s
		r.Stage, r.State = 2, "waiting"
		return p.saveRotation(ctx, tenant, r, pl, 1, by, fmt.Sprintf("new key published at t0; signers may switch from %s (t0 + C)", s.Switch.Format(time.RFC3339)))
	case r.Kind == "token-key" && r.Stage == 2:
		// The signers have switched.
		if now.Before(pl.Schedule.Switch) {
			return fmt.Errorf("%w: signers may not switch before %s (t0 + C): a verifier may still hold a key set without the new key", ErrNotYet, pl.Schedule.Switch.Format(time.RFC3339))
		}
		pl.Switched = &now
		r.Stage, r.State = 3, "waiting"
		pl.Branch, pl.PR, pl.Merged = "", 0, false
		at := pl.RemoveAt()
		if err := p.saveRotation(ctx, tenant, r, pl, 2, by, fmt.Sprintf("signers switched; the old key may be removed from %s", at.Format(time.RFC3339))); err != nil {
			return err
		}
		_, err = p.DB.EnqueueAfter(ctx, tenant, "rotation.stage", id+"/open/3", rotationJob{Rotation: id, Op: "open", Stage: 3}, at.Sub(now))
		return err
	case r.Kind == "deploy-key" && r.Stage == 1:
		_, err = p.DB.Enqueue(ctx, tenant, "deploykey.replace", id+"/finish", rotationJob{Rotation: id, Op: "finish"})
		if err == nil {
			err = p.saveRotation(ctx, tenant, r, pl, 1, by, "pipeline confirmed to work with the new key")
		}
		return err
	}
	return fmt.Errorf("%w: nothing to confirm at stage %d", ErrNotYet, r.Stage)
}

// SwitchSigners opens the pull request that switches the signing key, when
// the rotation names a signer file. It is refused before t1.
func (p *Platform) SwitchSigners(ctx context.Context, tenant, id string) error {
	r, pl, err := p.loadRotation(ctx, tenant, id)
	if err != nil {
		return err
	}
	if r.Kind != "token-key" || r.Stage != 2 || pl.Token.SignerFile == "" {
		return fmt.Errorf("%w: no signer switch to open", ErrNotYet)
	}
	if now := p.now(); now.Before(pl.Schedule.Switch) {
		return fmt.Errorf("%w: the switch may not open before %s (t0 + C)", ErrNotYet, pl.Schedule.Switch.Format(time.RFC3339))
	}
	_, err = p.DB.Enqueue(ctx, tenant, "rotation.stage", id+"/open/2", rotationJob{Rotation: id, Op: "open", Stage: 2})
	return err
}

// ForceRemoval opens the host-key removal before every known client has
// connected; the pull request lists the clients that will fail.
func (p *Platform) ForceRemoval(ctx context.Context, tenant, id, by string) error {
	r, pl, err := p.loadRotation(ctx, tenant, id)
	if err != nil {
		return err
	}
	if r.Kind != "ssh-host-key" || r.Stage != 2 {
		return fmt.Errorf("%w: only a host-key rotation waiting for readiness can be forced", ErrNotYet)
	}
	pl.Forced = true
	if err := p.saveRotation(ctx, tenant, r, pl, 2, by, "removal forced before readiness"); err != nil {
		return err
	}
	_, err = p.DB.Enqueue(ctx, tenant, "rotation.stage", id+"/open/3", rotationJob{Rotation: id, Op: "open", Stage: 3})
	return err
}

// StopRotation ends a rotation where it is. Pull requests already open
// stay open for the customer to close.
func (p *Platform) StopRotation(ctx context.Context, tenant, id, by string) error {
	r, pl, err := p.loadRotation(ctx, tenant, id)
	if err != nil {
		return err
	}
	if r.State == "done" || r.State == "stopped" {
		return nil
	}
	r.State = "stopped"
	return p.saveRotation(ctx, tenant, r, pl, r.Stage, by, "stopped")
}

func (p *Platform) rotationStage(ctx context.Context, j *store.Job) error {
	var rj rotationJob
	if err := json.Unmarshal(j.Payload, &rj); err != nil {
		return err
	}
	r, pl, err := p.loadRotation(ctx, j.Tenant, rj.Rotation)
	if err != nil {
		return err
	}
	if r.State == "done" || r.State == "stopped" {
		return nil
	}
	switch rj.Op {
	case "open":
		return p.openRotationPR(ctx, j.Tenant, r, pl, rj.Stage)
	case "read", "collect":
		return p.readClients(ctx, j.Tenant, r, pl, rj)
	}
	return fmt.Errorf("unknown rotation op %q", rj.Op)
}

// openRotationPR opens the pull request of a stage, if the stage's
// condition holds when the job runs.
func (p *Platform) openRotationPR(ctx context.Context, tenant string, r store.Rotation, pl rotationPlan, stage int) error {
	var file, title, body string
	var edit func(string) (string, error)
	from := r.Stage
	switch {
	case r.Kind == "ssh-host-key" && stage == 1 && r.Stage == 0:
		hk := pl.HostKey
		file, title = hk.Config, "SSH host key, stage 1 of 3: offer "+hk.NewKey+" beside "+hk.OldKey
		edit = func(cfg string) (string, error) { return hostkey.AddHostKey(cfg, hk.NewKey) }
		body = fmt.Sprintf("This adds a `HostKey` line for the new key after the existing ones. Clients that connect learn it "+
			"through OpenSSH's host-key update extension, over a session the old key authenticates (on by default since OpenSSH 8.5).\n\n"+
			"**Before merging**, create the key on the server:\n\n    ssh-keygen -q -t %s -N '' -f %s\n\n"+
			"After merging and reloading sshd, say so on the board: readiness counts sessions from then. The old key is removed "+
			"(stage 3) only when every client seen in the 90 days before is seen again.\n", keygenType(hk.NewType), hk.NewKey)
	case r.Kind == "ssh-host-key" && stage == 3 && r.Stage == 2:
		hk := pl.HostKey
		file, title = hk.Config, "SSH host key, stage 3 of 3: remove "+hk.OldKey
		edit = func(cfg string) (string, error) { return hostkey.RemoveHostKey(cfg, hk.OldKey) }
		var b strings.Builder
		if rd := pl.Readiness; rd != nil {
			fmt.Fprintf(&b, "Readiness from the server's log: %d known clients, %d seen since stage 1.\n\n", rd.Known, rd.Updated)
			if len(rd.Remaining) > 0 {
				fmt.Fprintf(&b, "**Forced before readiness.** These clients have not connected since stage 1 and will fail with "+
					"\"Host key verification failed\" until their known-hosts entry is updated:\n\n")
				for _, c := range rd.Remaining {
					fmt.Fprintf(&b, "- `%s`\n", c)
				}
				b.WriteString("\n")
			}
		}
		b.WriteString("This removes the old `HostKey` line. Clients that updated keep only the new key. CI jobs that pin a known-hosts " +
			"file need the new key there, or a move to host certificates.\n")
		body = b.String()
	case r.Kind == "token-key" && stage == 1 && r.Stage == 0:
		tk := pl.Token
		file, title = tk.File, "Token key, stage 1 of 3: publish "+tk.New.Kid
		edit = func(set string) (string, error) {
			b, err := tokenkey.AddKey([]byte(set), tk.New)
			return string(b), err
		}
		body = fmt.Sprintf("This publishes the new verification key `%s` beside `%s`. Nothing signs with it yet.\n\n"+
			"After merging, deploy the key set and say so on the board. Signers may switch from t0 + C, where C = %s is the longest "+
			"any verifier caches the key set: please confirm that bound, including verifiers outside this repository. The old key "+
			"is removed at t1 + W + L + S (W = %s, L = %s, S = %s); until then switching back is safe.\n",
			tk.New.Kid, tk.OldKid, tk.CacheMax, tk.Switch, tk.TokenLife, tk.Skew)
	case r.Kind == "token-key" && stage == 2 && r.Stage == 2:
		tk := pl.Token
		if p.now().Before(pl.Schedule.Switch) {
			return nil // refused when asked; a job left from before is dropped
		}
		file, title = tk.SignerFile, "Token key, stage 2 of 3: sign with "+tk.New.Kid
		edit = func(s string) (string, error) {
			if !strings.Contains(s, tk.OldKid) {
				return "", fmt.Errorf("%s does not name %s", tk.SignerFile, tk.OldKid)
			}
			return strings.ReplaceAll(s, tk.OldKid, tk.New.Kid), nil
		}
		body = fmt.Sprintf("Signers switch from `%s` to `%s`. t1 = %s has passed, so every verifier holds the new key. "+
			"When every signer has switched, say so on the board.\n", tk.OldKid, tk.New.Kid, pl.Schedule.Switch.Format(time.RFC3339))
	case r.Kind == "token-key" && stage == 3 && r.Stage == 3:
		tk := pl.Token
		if at := pl.RemoveAt(); p.now().Before(at) {
			_, err := p.DB.EnqueueAfter(ctx, tenant, "rotation.stage", fmt.Sprintf("%s/open/3/%d", r.ID, at.Unix()),
				rotationJob{Rotation: r.ID, Op: "open", Stage: 3}, at.Sub(p.now()))
			return err
		}
		if pl.PR != 0 {
			return nil
		}
		file, title = tk.File, "Token key, stage 3 of 3: remove "+tk.OldKid
		edit = func(set string) (string, error) {
			b, err := tokenkey.RemoveKey([]byte(set), tk.OldKid)
			return string(b), err
		}
		body = fmt.Sprintf("Every token signed with `%s` has expired (the last was issued by %s and lives at most %s, plus %s of skew), "+
			"so removing it rejects no valid token.\n", tk.OldKid, maxTime(pl.Schedule.Switch.Add(tk.Switch), *pl.Switched).Format(time.RFC3339), tk.TokenLife, tk.Skew)
	default:
		return nil // the rotation has moved on since the job was queued
	}
	rp, err := p.repoByName(ctx, tenant, pl.Repo)
	if err != nil {
		return err
	}
	owner, name, _ := strings.Cut(pl.Repo, "/")
	c := p.Broker.Client(ghapp.ChangeScope(rp.Installation, name))
	before, err := ghapp.ReadFile(ctx, c, owner, name, file)
	if err != nil {
		return err
	}
	after, err := edit(before)
	if err != nil {
		r.State = "stopped"
		return p.saveRotation(ctx, tenant, r, pl, from, "", "stage "+fmt.Sprint(stage)+" cannot be written: "+err.Error())
	}
	branch := fmt.Sprintf("autopilot/rotation-%s-%d", r.ID, stage)
	o, err := ghapp.OpenChange(ctx, c, ghapp.ChangeRequest{Owner: owner, Repo: name, Branch: branch, Title: title, Body: body,
		CommitMessage: "autopilot: " + title, Files: []ghapp.FileChange{{Path: file, Before: before, After: after}}})
	if err != nil {
		if errors.Is(err, ghapp.ErrStale) || errors.Is(err, ghapp.ErrHuman) || errors.Is(err, ghapp.ErrWorkflow) {
			r.State = "stopped"
			return p.saveRotation(ctx, tenant, r, pl, from, "", err.Error())
		}
		return err
	}
	pl.Branch, pl.PR, pl.Merged = branch, o.PR, false
	pl.PRs = append(pl.PRs, o.PR)
	if stage != 2 {
		r.Stage = stage
	}
	r.State = "waiting"
	return p.saveRotation(ctx, tenant, r, pl, from, "", fmt.Sprintf("stage %d: pull request #%d opened", stage, o.PR))
}

// rotationMerged records the merge of a stage's pull request. A host key
// or token key then waits for the customer to deploy and confirm; a merged
// removal ends the rotation.
func (p *Platform) rotationMerged(ctx context.Context, tenant, branch string, merged bool) error {
	r, err := p.DB.RotationByBranch(ctx, tenant, branch)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var pl rotationPlan
	json.Unmarshal(r.Plan, &pl)
	if !merged {
		return p.saveRotation(ctx, tenant, r, pl, r.Stage, "", fmt.Sprintf("pull request #%d closed without merging: reopen it, or stop the rotation", pl.PR))
	}
	if pl.Merged {
		return nil
	}
	pl.Merged = true
	text := fmt.Sprintf("pull request #%d merged", pl.PR)
	if r.Stage == 3 {
		r.State = "done"
		text += "; rotation complete"
	}
	return p.saveRotation(ctx, tenant, r, pl, r.Stage, "", text)
}

// readClients asks the runner for the client identities in sshd's log
// since the last read, records them, and opens the removal when every
// known client has connected since stage 1.
func (p *Platform) readClients(ctx context.Context, tenant string, r store.Rotation, pl rotationPlan, rj rotationJob) error {
	if r.Kind != "ssh-host-key" || r.Stage > 2 {
		return nil
	}
	hk := pl.HostKey
	next := func(n int) error {
		_, err := p.DB.EnqueueAfter(ctx, tenant, "rotation.stage", fmt.Sprintf("%s/read/%d", r.ID, n),
			rotationJob{Rotation: r.ID, Op: "read", N: n}, RotationPoll)
		return err
	}
	if rj.Op == "read" {
		cur := pl.Cursor
		if cur == nil {
			cur = &runner.Cursor{} // the first read takes the log from its start, for the clients of the lookback
		}
		id, err := p.RunnerJob(ctx, tenant, fmt.Sprintf("rotation/%s/%d", r.ID, rj.N), runner.Job{Kind: "sshd-auth", Path: hk.Log, Runner: hk.Runner, Cursor: cur})
		if err != nil {
			return err
		}
		_, err = p.DB.EnqueueAfter(ctx, tenant, "rotation.stage", fmt.Sprintf("%s/collect/%d/1", r.ID, rj.N),
			rotationJob{Rotation: r.ID, Op: "collect", N: rj.N, Job: id, Asked: p.now().UTC(), Try: 1}, CanaryPoll)
		return err
	}
	res, done, err := p.RunnerResult(ctx, tenant, rj.Job)
	if err != nil {
		return err
	}
	if !done {
		if p.now().Sub(rj.Asked) < CanaryPatience {
			rj.Try++
			_, err := p.DB.EnqueueAfter(ctx, tenant, "rotation.stage", fmt.Sprintf("%s/collect/%d/%d", r.ID, rj.N, rj.Try), rj, CanaryPoll)
			return err
		}
		return next(rj.N + 1) // the runner did not answer: try at the next read
	}
	if res.Refused != "" || res.Error != "" {
		pl.Note = "the runner could not read " + hk.Log + ": " + res.Refused + res.Error
		if err := p.saveRotation(ctx, tenant, r, pl, r.Stage, "", pl.Note); err != nil {
			return err
		}
		return next(rj.N + 1)
	}
	stage1 := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	if pl.Stage1 != nil {
		stage1 = *pl.Stage1
	}
	var seen []store.ClientSeen
	for _, c := range res.Clients {
		seen = append(seen, store.ClientSeen{ID: c.ID, First: c.First, Last: c.Last})
	}
	if err := p.DB.SeeClients(ctx, tenant, r.ID, stage1, seen); err != nil {
		return err
	}
	now := p.now().UTC()
	pl.Cursor, pl.Read, pl.Note = res.Cursor, &now, ""
	if pl.Stage1 != nil {
		cs, err := p.DB.RotationClients(ctx, tenant, r.ID)
		if err != nil {
			return err
		}
		rd := readiness(cs, *pl.Stage1, pl.Lookback)
		pl.Readiness = &rd
	}
	if err := p.saveRotation(ctx, tenant, r, pl, r.Stage, "", ""); err != nil {
		return err
	}
	if r.Stage == 2 && pl.Readiness != nil && pl.Readiness.Ready {
		_, err := p.DB.Enqueue(ctx, tenant, "rotation.stage", r.ID+"/open/3", rotationJob{Rotation: r.ID, Op: "open", Stage: 3})
		return err
	}
	return next(rj.N + 1)
}

// readiness is hostkey.Ready over the stored sightings: known are the
// clients seen in the lookback before stage 1 and those seen since;
// updated are those seen since.
func readiness(cs []store.RotationClient, stage1 time.Time, lookback time.Duration) hostkey.Readiness {
	var sessions []hostkey.Accepted
	for _, c := range cs {
		user, fp, _ := strings.Cut(c.ID, " ")
		a := hostkey.Accepted{User: user, KeyFP: fp}
		if fp == "" {
			a.User, a.From, _ = strings.Cut(c.ID, "@")
		}
		if c.LastBefore != nil {
			a.Time = *c.LastBefore
			sessions = append(sessions, a)
		}
		if c.FirstAfter != nil {
			a.Time = *c.FirstAfter
			sessions = append(sessions, a)
		}
	}
	return hostkey.Ready(sessions, stage1, lookback)
}

func keygenType(t string) string {
	switch t {
	case "ecdsa-sha2-nistp384":
		return "ecdsa -b 384"
	case "ssh-mldsa44-ed25519":
		return "mldsa44-ed25519"
	}
	return "ed25519"
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// CheckDeployKeys queues an inventory of every repository's deploy keys.
func (p *Platform) CheckDeployKeys(ctx context.Context, tenant string) error {
	repos, err := p.DB.Repos(ctx, tenant)
	if err != nil {
		return err
	}
	for _, r := range repos {
		if _, err := p.DB.Enqueue(ctx, tenant, "deploykey.replace", fmt.Sprintf("inventory/%d/%d", r.ID, p.now().Unix()),
			rotationJob{Op: "inventory", Repo: r.ID}); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceDeployKey begins replacing a deploy key with a new public key,
// with the old key's access.
func (p *Platform) ReplaceDeployKey(ctx context.Context, tenant string, repo, keyID int64, newPub, by string) (string, error) {
	keys, err := p.DB.DeployKeys(ctx, tenant)
	if err != nil {
		return "", err
	}
	var old *store.DeployKey
	for i, k := range keys {
		if k.RepoID == repo && k.KeyID == keyID {
			old = &keys[i]
		}
	}
	if old == nil {
		return "", store.ErrNotFound
	}
	newPub = strings.TrimSpace(newPub)
	typ, bits, err := deploykey.Describe(newPub)
	if err != nil {
		return "", fmt.Errorf("the new key is not an OpenSSH public key: %v", err)
	}
	if nf := deploykey.Judge(old.Repo, deploykey.Key{Key: newPub}); nf.Status != "keep" {
		return "", fmt.Errorf("the new key would itself need replacing (%s %d bits): %s", typ, bits, nf.Reason)
	}
	spec := DeployKeySpec{OldID: old.KeyID, OldTitle: old.Title, ReadOnly: old.ReadOnly, NewPub: newPub, Title: old.Title + " (rotated " + p.now().UTC().Format("2006-01-02") + ")"}
	pl := rotationPlan{Repo: old.Repo, Deploy: &spec}
	b, _ := json.Marshal(pl)
	id, err := p.DB.NewRotation(ctx, tenant, "deploy-key", repo, fmt.Sprintf("%s deploy key %d (%s)", old.Repo, old.KeyID, old.Title), b, by)
	if err != nil {
		return "", err
	}
	_, err = p.DB.Enqueue(ctx, tenant, "deploykey.replace", id+"/add", rotationJob{Rotation: id, Op: "add"})
	return id, err
}

// needAdministration explains a refusal for want of the optional
// administration permission that deploy keys need.
const needAdministration = "the App needs the administration permission (read to list deploy keys, write to replace them): " +
	"grant it in the App's settings on GitHub to use deploy-key rotation"

func (p *Platform) deployKeyJob(ctx context.Context, j *store.Job) error {
	var rj rotationJob
	if err := json.Unmarshal(j.Payload, &rj); err != nil {
		return err
	}
	if rj.Op == "inventory" {
		repos, err := p.DB.Repos(ctx, j.Tenant)
		if err != nil {
			return err
		}
		for _, rp := range repos {
			if rp.ID != rj.Repo {
				continue
			}
			owner, name, _ := strings.Cut(rp.FullName, "/")
			fs, err := deploykey.Inventory(ctx, p.Broker.Client(ghapp.AdminScope(rp.Installation, name, "read")), owner, name)
			if ghapp.IsStatus(err, 403) || ghapp.IsStatus(err, 422) {
				if p.Log != nil {
					p.Log.Info("deploy keys", "repo", rp.FullName, "note", needAdministration)
				}
				return nil
			}
			if err != nil {
				return err
			}
			var keys []store.DeployKey
			for _, f := range fs {
				keys = append(keys, store.DeployKey{KeyID: f.KeyID, Title: f.Title, KeyType: f.Type, Bits: f.Bits, ReadOnly: !f.Write, Status: f.Status, Reason: f.Reason})
			}
			return p.DB.SetDeployKeys(ctx, j.Tenant, rp.ID, keys)
		}
		return nil
	}
	r, pl, err := p.loadRotation(ctx, j.Tenant, rj.Rotation)
	if err != nil {
		return err
	}
	if r.State == "done" || r.State == "stopped" {
		return nil
	}
	rp, err := p.repoByName(ctx, j.Tenant, pl.Repo)
	if err != nil {
		return err
	}
	owner, name, _ := strings.Cut(pl.Repo, "/")
	c := p.Broker.Client(ghapp.AdminScope(rp.Installation, name, "write"))
	d := pl.Deploy
	from := r.Stage
	switch {
	case rj.Op == "add" && r.Stage == 0:
		rep, err := deploykey.Add(ctx, c, owner, name, deploykey.Key{ID: d.OldID, ReadOnly: d.ReadOnly}, d.NewPub, d.Title)
		switch {
		case ghapp.IsStatus(err, 403) || ghapp.IsStatus(err, 422) && strings.Contains(err.Error(), "permission"):
			r.State = "stopped"
			return p.saveRotation(ctx, j.Tenant, r, pl, from, "", needAdministration)
		case ghapp.IsStatus(err, 422):
			r.State = "stopped"
			return p.saveRotation(ctx, j.Tenant, r, pl, from, "", "GitHub refused the new key: "+err.Error()+" (a key can be a deploy key of one repository only)")
		case err != nil:
			return err
		}
		pl.Replacement = &rep
		r.Stage, r.State = 1, "waiting"
		access := "write"
		if d.ReadOnly {
			access = "read-only"
		}
		return p.saveRotation(ctx, j.Tenant, r, pl, from, "", fmt.Sprintf("new deploy key %d added with the old key's access (%s); "+
			"put its private half in the pipeline's secrets, run the pipeline once, then confirm", rep.NewID, access))
	case rj.Op == "finish" && r.Stage == 1:
		rep, err := deploykey.Finish(ctx, c, owner, name, *pl.Replacement, true)
		if ghapp.IsStatus(err, 403) || ghapp.IsStatus(err, 422) {
			r.State = "stopped"
			return p.saveRotation(ctx, j.Tenant, r, pl, from, "", needAdministration)
		}
		if err != nil {
			return err
		}
		pl.Replacement = &rep
		r.Stage, r.State = 3, "done"
		if err := p.saveRotation(ctx, j.Tenant, r, pl, from, "", fmt.Sprintf("old deploy key %d deleted; rotation complete", d.OldID)); err != nil {
			return err
		}
		_, err = p.DB.Enqueue(ctx, j.Tenant, "deploykey.replace", fmt.Sprintf("inventory/%d/%s", rp.ID, r.ID), rotationJob{Op: "inventory", Repo: rp.ID})
		return err
	}
	return nil
}
