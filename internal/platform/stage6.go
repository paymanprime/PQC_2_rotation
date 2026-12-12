package platform

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/auditlog"
	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/awssig"
	"github.com/paymanprime/rotation_pqc/internal/cmk"
	"github.com/paymanprime/rotation_pqc/internal/datakeys"
	"github.com/paymanprime/rotation_pqc/internal/s3obj"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/store"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

// auditOpt adds to an event: withIP names the address a request came from.
type auditOpt func(*auditlog.Event)

func withIP(r *http.Request) auditOpt { return func(e *auditlog.Event) { e.IP = clientIP(r) } }

// clientIP is the address the load balancer saw: the last entry of
// X-Forwarded-For, which it appends (earlier entries are the client's own
// claim), or the peer address without one.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[len(parts)-1]); net.ParseIP(ip) != nil {
			return ip
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && net.ParseIP(host) != nil {
		return host
	}
	return ""
}

// audit records an event, logging rather than failing when it cannot: the
// change it describes has already happened.
func (p *Platform) audit(ctx context.Context, tenant, by, action, target string, details map[string]any, opts ...auditOpt) {
	e := auditlog.Event{Actor: store.Actor(by), Action: action, Target: target, Details: details}
	for _, o := range opts {
		o(&e)
	}
	if _, err := p.DB.Audit(ctx, tenant, p.now(), e); err != nil && p.Log != nil {
		p.Log.Warn("audit", "tenant", tenant, "action", action, "err", err)
	}
}

// --- Customer-managed keys (S6.7) ------------------------------------------

// AWSKMS is the customer's key in its own account, reached with the
// worker's credentials: the customer's key policy names the worker role
// and binds it to the tenant through the encryption context.
type AWSKMS struct{ C *awsconn.Client }

func kmsRegion(arn string) (string, error) {
	p := strings.Split(arn, ":")
	if len(p) < 6 || p[2] != "kms" {
		return "", fmt.Errorf("not a KMS key ARN: %q", arn)
	}
	return p[3], nil
}

// unavailable maps the answers that mean the customer withdrew access (or
// the key is gone) to cmk.ErrUnavailable: the product fails closed on them.
func unavailable(err error) error {
	if err == nil {
		return nil
	}
	for _, s := range []string{"DisabledException", "KMSInvalidStateException", "AccessDeniedException", "NotFoundException", "KeyUnavailableException"} {
		if strings.Contains(err.Error(), s) {
			return errors.Join(cmk.ErrUnavailable, err)
		}
	}
	return err
}

func (k AWSKMS) GenerateDataKey(ctx context.Context, keyARN string, encCtx map[string]string) ([]byte, []byte, error) {
	region, err := kmsRegion(keyARN)
	if err != nil {
		return nil, nil, err
	}
	var out struct {
		Plaintext      []byte
		CiphertextBlob []byte
	}
	err = k.C.JSON(ctx, "kms", region, "TrentService.GenerateDataKey", map[string]any{"KeyId": keyARN, "KeySpec": "AES_256", "EncryptionContext": encCtx}, &out)
	if err != nil {
		return nil, nil, unavailable(err)
	}
	return out.Plaintext, out.CiphertextBlob, nil
}

func (k AWSKMS) Decrypt(ctx context.Context, keyARN string, wrapped []byte, encCtx map[string]string) ([]byte, error) {
	region, err := kmsRegion(keyARN)
	if err != nil {
		return nil, err
	}
	var out struct{ Plaintext []byte }
	err = k.C.JSON(ctx, "kms", region, "TrentService.Decrypt", map[string]any{"KeyId": keyARN, "CiphertextBlob": wrapped, "EncryptionContext": encCtx}, &out)
	if err != nil {
		return nil, unavailable(err)
	}
	return out.Plaintext, nil
}

// NewKeyring is the worker's keyring: outages and recoveries become the
// key's state and audit events, once each.
func (p *Platform) NewKeyring(kms cmk.KMS) *cmk.Keyring {
	return &cmk.Keyring{KMS: kms, Now: p.now,
		OnUnavailable: func(tenant, keyARN string) {
			if _, err := p.DB.SetCMKState(context.Background(), tenant, "unavailable", p.now()); err != nil && p.Log != nil {
				p.Log.Warn("cmk state", "tenant", tenant, "err", err)
			}
		},
		OnRestored: func(tenant, keyARN string) {
			p.DB.SetCMKState(context.Background(), tenant, "ok", p.now())
		}}
}

// CMKPurpose is what the change blobs are sealed for: the files of a
// repository kept between a scan and its pull request.
const CMKPurpose = "repo-snapshot"

var cmkMagic = []byte("autopilot-cmk/v1\n")

// CMKBlobs seals a tenant's objects under its own key when it has one,
// and fails closed when the key is unavailable: nothing is written in
// plain text for a tenant that asked for its key.
type CMKBlobs struct {
	Inner Blobs
	P     *Platform
}

func tenantOf(key string) string { t, _, _ := strings.Cut(key, "/"); return t }

func (c *CMKBlobs) Put(ctx context.Context, key string, b []byte) error {
	t := tenantOf(key)
	k, err := c.P.DB.CMK(ctx, t)
	if errors.Is(err, store.ErrNotFound) {
		return c.Inner.Put(ctx, key, b)
	}
	if err != nil {
		return err
	}
	if c.P.Keyring == nil {
		return errors.New("cmk: the tenant has a key but this process has no keyring")
	}
	env, err := c.P.Keyring.Seal(ctx, cmk.Tenant{ID: t, KeyARN: k.KeyARN}, CMKPurpose, key, b)
	if err != nil {
		return err
	}
	j, _ := json.Marshal(env)
	return c.Inner.Put(ctx, key, append(append([]byte{}, cmkMagic...), j...))
}

func (c *CMKBlobs) Get(ctx context.Context, key string) ([]byte, error) {
	raw, err := c.Inner.Get(ctx, key)
	if err != nil || !bytes.HasPrefix(raw, cmkMagic) {
		return raw, err // written before the tenant's key, or never sealed
	}
	env, err := parseEnvelope(raw)
	if err != nil {
		return nil, err
	}
	if c.P.Keyring == nil {
		return nil, errors.New("cmk: sealed object and no keyring")
	}
	return c.P.Keyring.Open(ctx, cmk.Tenant{ID: tenantOf(key), KeyARN: env.Key}, CMKPurpose, key, env)
}

func parseEnvelope(raw []byte) (cmk.Envelope, error) {
	var env cmk.Envelope
	if err := json.Unmarshal(raw[len(cmkMagic):], &env); err != nil || env.V != 1 {
		return env, errors.New("cmk: bad envelope")
	}
	return env, nil
}

// cmkRewrap moves every object of the tenant to its current key: after a
// key change, the old key can be disabled once this has run.
func (p *Platform) cmkRewrap(ctx context.Context, j *store.Job) error {
	c, ok := p.Blobs.(*CMKBlobs)
	if !ok {
		return nil
	}
	k, err := p.DB.CMK(ctx, j.Tenant)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	// The key is tried first: a key the policy does not open to us is
	// recorded as unavailable now, not at the next scan.
	if _, err := p.Keyring.Seal(ctx, cmk.Tenant{ID: j.Tenant, KeyARN: k.KeyARN}, CMKPurpose, j.Tenant+"/probe", []byte("probe")); err != nil {
		if errors.Is(err, cmk.ErrUnavailable) {
			return nil // recorded by the keyring; the customer fixes the key and saves it again
		}
		return err
	}
	ids, err := p.DB.ChangeIDs(ctx, j.Tenant)
	if err != nil {
		return err
	}
	moved := 0
	for _, id := range ids {
		key := j.Tenant + "/" + id
		raw, err := c.Inner.Get(ctx, key)
		if err != nil {
			continue // not kept (planned before blobs, or expired)
		}
		if bytes.HasPrefix(raw, cmkMagic) {
			if env, err := parseEnvelope(raw); err == nil && env.Key == k.KeyARN {
				continue
			}
		}
		pt, err := c.Get(ctx, key)
		if err != nil {
			return err
		}
		if err := c.Put(ctx, key, pt); err != nil {
			return err
		}
		moved++
	}
	if p.Log != nil {
		p.Log.Info("cmk rewrap", "tenant", j.Tenant, "objects", moved)
	}
	return nil
}

// --- Audit exports (S6.6) ---------------------------------------------------

// CustomerBuckets writes into a bucket in the customer's account, which
// its bucket policy opens to the worker role.
type CustomerBuckets interface {
	Put(ctx context.Context, region, bucket, key string, body []byte, owner string) error
}

// S3CustomerBuckets writes with the worker's credentials and names the
// account that must own the bucket, so a bucket name someone else holds is
// never written to.
type S3CustomerBuckets struct {
	Creds    awssig.Provider
	HTTP     *http.Client
	Endpoint func(region, bucket string) string // tests only
}

func (b S3CustomerBuckets) Put(ctx context.Context, region, bucket, key string, body []byte, owner string) error {
	c := &s3obj.Client{Creds: b.Creds, Region: region, HTTP: b.HTTP}
	if b.Endpoint != nil {
		c.Endpoint = func(bucket string) string { return b.Endpoint(region, bucket) }
	}
	return c.PutWithHeaders(ctx, bucket, key, body, "application/octet-stream", map[string]string{"x-amz-expected-bucket-owner": owner})
}

// ExportBatchSize is the most events in one export object.
const ExportBatchSize = 1000

// ExportEvery is how often a tenant's new events are exported.
const ExportEvery = time.Hour

type auditExportPayload struct {
	Chain bool `json:"chain"` // queue the next run
}

// auditExport writes the tenant's events not yet exported, in batches,
// each sealed to the customer's key, with a manifest beside it.
func (p *Platform) auditExport(ctx context.Context, j *store.Job) error {
	var pl auditExportPayload
	json.Unmarshal(j.Payload, &pl)
	r, err := p.DB.AuditRecipientFor(ctx, j.Tenant)
	if errors.Is(err, store.ErrNotFound) {
		return nil // export turned off
	}
	if err != nil {
		return err
	}
	if pl.Chain {
		// The next run is queued first, so a bucket that refuses writes
		// for a while does not stop the hourly exports for good.
		next := p.now().Add(ExportEvery).Truncate(ExportEvery)
		if _, err := p.DB.EnqueueAfter(ctx, j.Tenant, "audit.export", fmt.Sprintf("%s/%d", j.Tenant, next.Unix()), auditExportPayload{Chain: true}, next.Sub(p.now())); err != nil {
			return err
		}
	}
	if p.Buckets == nil {
		return errors.New("no customer bucket writer in this process")
	}
	last, err := p.DB.LastAuditExport(ctx, j.Tenant)
	if err != nil {
		return err
	}
	head, _, err := p.DB.AuditHead(ctx, j.Tenant)
	if err != nil {
		return err
	}
	for from := last + 1; from <= head; from += ExportBatchSize {
		to := min(from+ExportBatchSize-1, head)
		prev, lines, err := p.DB.AuditRange(ctx, j.Tenant, from, to)
		if err != nil {
			return err
		}
		blob, m, err := auditlog.ExportBatch(j.Tenant, from, prev, lines, r.PublicKey)
		if err != nil {
			return err
		}
		key := fmt.Sprintf("autopilot-audit/%s/%010d-%010d", j.Tenant, from, to)
		mj, _ := json.MarshalIndent(m, "", "  ")
		if err := p.Buckets.Put(ctx, r.Region, r.Bucket, key+".hpke", blob, r.AccountID); err != nil {
			return err
		}
		if err := p.Buckets.Put(ctx, r.Region, r.Bucket, key+".json", mj, r.AccountID); err != nil {
			return err
		}
		if err := p.DB.AddAuditExport(ctx, j.Tenant, store.AuditExportRow{From: from, To: to, ObjectKey: key, Manifest: mj}, p.now()); err != nil {
			return err
		}
	}
	return nil
}

// anchorAudit records the tenant's audit head in its evidence chain, so
// the day's signed evidence head covers the audit log too: an export's
// head hash can then be checked against a signed one.
func (p *Platform) anchorAudit(ctx context.Context, tenant string) error {
	seq, hash, err := p.DB.AuditHead(ctx, tenant)
	if err != nil || seq == 0 {
		return err
	}
	_, err = p.DB.AppendEvidence(ctx, tenant, "audit.head", fmt.Sprintf("audit/%d", seq), p.now(),
		map[string]any{"seq": seq, "hash": hex.EncodeToString(hash[:])})
	return err
}

// --- Data-encryption keys: step 2 of the SOPS plan (S6.3) -----------------

type sopsPayload struct {
	Finding    string   `json:"finding"`
	Recipients []string `json:"recipients"`
	By         string   `json:"by"`
}

// SOPSRules are the findings step 2 of the plan changes: creation rules
// whose recipients include classical ones.
var SOPSRules = map[string]bool{"data.sops.classical-recipients": true, "data.sops.pq-undermined": true}

// RequestSOPSChange queues step 2 for one creation rule, with the
// post-quantum recipients the customer generated in step 1.
func (p *Platform) RequestSOPSChange(ctx context.Context, tenant, finding string, recipients []string, by string) error {
	f, err := p.DB.FindingByID(ctx, tenant, finding)
	if err != nil {
		return err
	}
	if !SOPSRules[f.Rule] {
		return errors.New("only a SOPS creation rule with classical recipients is changed this way")
	}
	if f.Source != "repo" {
		return errors.New("SOPS changes are proposed for GitHub repositories; edit a GitLab project's .sops.yaml by hand for now")
	}
	if len(recipients) == 0 || len(recipients) > 20 {
		return errors.New("give between one and twenty post-quantum recipients")
	}
	for _, r := range recipients {
		if k := datakeys.ClassifyAge(r).Kind; k != "age-pq" {
			return fmt.Errorf("%.24s… is not a post-quantum age recipient; generate one with age-keygen -pq", r)
		}
	}
	_, err = p.DB.Enqueue(ctx, tenant, "datakeys.plan", fmt.Sprintf("%s/%d", finding, p.now().UnixNano()), sopsPayload{finding, recipients, by})
	return err
}

// planSOPS makes step 2 a verified change: the rule's recipients replaced
// in .sops.yaml, the repository scanned again with the edit, and the
// change kept only if the rule's finding is gone and no data finding is
// new. The pull request lists steps 3 to 5, which the customer runs.
func (p *Platform) planSOPS(ctx context.Context, j *store.Job) error {
	var pl sopsPayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	ref := "datakeys/" + pl.Finding + "/" + fmt.Sprint(j.ID)
	if _, err := p.DB.EvidenceByRef(ctx, j.Tenant, ref); err == nil {
		return nil // done by an earlier attempt
	}
	f, err := p.DB.FindingByID(ctx, j.Tenant, pl.Finding)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var loc struct {
		Repo, File, Subject string
		Line                int
	}
	json.Unmarshal(f.Location, &loc)
	outcome := func(checks []verify.Result, note, change string) error {
		pass := change != ""
		_, err := p.DB.AppendEvidence(ctx, j.Tenant, "datakeys.plan", ref, p.now(), map[string]any{
			"finding": f.FID, "rule": f.Rule, "repo": loc.Repo, "file": loc.File, "subject": loc.Subject, "recipients": len(pl.Recipients),
			"checks": checks, "pass": pass, "note": note, "change": change, "requested_by": pl.By})
		return err
	}
	repo, live, err := p.DB.RepoByID(ctx, j.Tenant, f.RepoID)
	if err != nil || !live {
		return err
	}
	if ok, err := p.DB.InstallationUsable(ctx, j.Tenant, repo.Installation); err != nil || !ok {
		return err
	}
	owner, name, _ := strings.Cut(repo.FullName, "/")
	sp := scanPayload{Installation: repo.Installation, RepoID: repo.ID, Owner: owner, Repo: name, Ref: "HEAD"}
	archive, sha, err := p.fetchArchive(ctx, j.Tenant, sp)
	if err != nil {
		return err
	}
	sp.Ref = sha
	in, err := p.scanInput(ctx, j.Tenant, repo.ID)
	if err != nil {
		return err
	}
	first := in
	first.Extract = []string{loc.File}
	before, err := p.Sandbox.Scan(ctx, archive, first)
	if err != nil {
		return err
	}
	var sf *scanjob.Finding
	known := map[string]bool{}
	for i := range before.Findings {
		known[before.Findings[i].FID] = true
		if repoFID(repo.ID, before.Findings[i].FID) == f.FID {
			sf = &before.Findings[i]
		}
	}
	content, ok := before.Extracted[loc.File]
	switch {
	case sf == nil:
		return outcome(nil, "the rule is no longer reported at "+short(sha), "")
	case !ok:
		return outcome(nil, "the file could not be read", "")
	}
	edited, err := datakeys.ReplaceRecipients(content, sf.Line, pl.Recipients)
	if err != nil {
		return outcome(nil, err.Error(), "")
	}
	again := in
	again.Overrides = map[string]string{loc.File: edited}
	after, err := p.Sandbox.Scan(ctx, archive, again)
	if err != nil {
		return err
	}
	gone, fresh := true, []string{}
	for _, g := range after.Findings {
		if repoFID(repo.ID, g.FID) == f.FID {
			gone = false
		}
		if g.Surface == "data" && !known[g.FID] {
			fresh = append(fresh, g.Rule+" "+g.Subject)
		}
	}
	checks := []verify.Result{
		{Property: "Recipients", Pass: true, Detail: fmt.Sprintf("%d post-quantum age recipient(s), each decoded as MLKEM768-X25519", len(pl.Recipients))},
		{Property: "Rule", Pass: gone, Detail: "re-scanned with the edit: " + map[bool]string{true: "the rule no longer wraps the data key for a classical recipient", false: "the rule is still reported"}[gone]},
		{Property: "Nothing new", Pass: len(fresh) == 0, Detail: map[bool]string{true: "no other data-encryption finding appears", false: "new findings: " + strings.Join(fresh, "; ")}[len(fresh) == 0]},
	}
	if !gone || len(fresh) > 0 {
		return outcome(checks, "the edit did not pass its checks", "")
	}
	// Steps 3 to 5 are the customer's: the files under the rule, rotated
	// where the plaintext is, then the values replaced at their source.
	var commands []string
	if re, err := regexp.Compile(strings.TrimPrefix(sf.Subject, "creation rule ")); err == nil {
		for _, g := range before.Findings {
			if g.Rule == "data.sops.file-classical" && re.MatchString(g.File) {
				commands = append(commands, "sops rotate -i "+g.File)
			}
		}
	}
	notes := []string{}
	for i, s := range datakeys.SOPSPlan() {
		if i >= 2 {
			notes = append(notes, fmt.Sprintf("step %d (%s): %s; done when %s", i+1, s.Who, s.What, s.Gate))
		}
	}
	file := scanjob.File{Path: loc.File, BeforeSHA256: sha256hex(content), AfterSHA256: sha256hex(edited), After: edited,
		Diff: redacted(verify.Unified(loc.File, content, edited))}
	results, _ := json.Marshal(checks)
	files, _ := json.Marshal([]map[string]string{{"Path": file.Path, "BeforeSHA256": file.BeforeSHA256, "AfterSHA256": file.AfterSHA256}})
	id, err := p.DB.SaveChange(ctx, j.Tenant, store.Change{FindingID: f.ID, Template: "data/sops-recipients", Branch: "autopilot/data-" + shortFID(f.FID),
		Status: "verified", Results: results, Diff: file.Diff, Files: files})
	if err != nil {
		return err
	}
	body, _ := json.Marshal(struct {
		Repo     scanPayload
		Files    []scanjob.File
		Commands []string
		Notes    []string
		Finding  scanjob.Finding
	}{sp, []scanjob.File{file}, commands, notes, *sf})
	if err := p.Blobs.Put(ctx, j.Tenant+"/"+id, body); err != nil {
		return err
	}
	return outcome(checks, "", id)
}
