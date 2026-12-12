package platform

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/md5"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/evidence"
	"github.com/paymanprime/rotation_pqc/internal/s3obj"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// The evidence chain's daily heads and exports (S4.4). Records are written
// with the state changes they describe (store.SaveEvidence, UpdateRotation,
// AddCanaryDecision, the PKI plan and the planner). The worker signs each
// tenant's head once a day with two KMS keys, and writes exports to the
// evidence bucket, which keeps them under Object Lock.

// HeadSigner holds the two head-signing keys. Only the worker has one.
type HeadSigner struct {
	P384     crypto.Signer          // ECDSA P-384 in KMS (ECDSA_SHA_384)
	MLDSA    evidence.MessageSigner // ML-DSA-65 in KMS (ML_DSA_SHAKE_256, RAW)
	MLDSAPub *mldsa.PublicKey
	P384Key  string // the KMS key ARNs, recorded beside the public keys
	MLDSAKey string
}

// ExportStore keeps exports: the evidence bucket in production.
type ExportStore interface {
	Put(ctx context.Context, key string, b []byte) error
}

// LockedBucket writes exports to a bucket with default Object Lock
// retention. Such a bucket refuses a PUT without an integrity header, so
// every PUT carries Content-MD5 and the SHA-256 checksum.
type LockedBucket struct {
	S3     *s3obj.Client
	Bucket string
}

func (l LockedBucket) Put(ctx context.Context, key string, b []byte) error {
	m := md5.Sum(b)
	return l.S3.PutWithHeaders(ctx, l.Bucket, key, b, "application/zip", map[string]string{
		"Content-MD5": base64.StdEncoding.EncodeToString(m[:])})
}

type signPayload struct {
	Day string `json:"day"` // 2027-06-02: one head per tenant per day
}

type exportPayload struct {
	By string `json:"by"`
}

// SignDay queues one evidence.sign job per tenant for a day and runs them
// all: "app worker -once evidence-sign", which the scheduler starts at
// 00:10 UTC. A job that fails stays queued for the long-running worker.
func (p *Platform) SignDay(ctx context.Context, day time.Time) (signed, failed int, err error) {
	ts, err := p.DB.TenantsForSigning(ctx)
	if err != nil {
		return 0, 0, err
	}
	d := day.UTC().Format("2006-01-02")
	for _, t := range ts {
		if _, err := p.DB.Enqueue(ctx, t, "evidence.sign", t+"/"+d, signPayload{d}); err != nil {
			return signed, failed, err
		}
	}
	for ctx.Err() == nil {
		j, err := p.DB.Claim(ctx, []string{"evidence.sign"}, 5*time.Minute)
		if err != nil {
			return signed, failed, err
		}
		if j == nil {
			break
		}
		if err := p.run(ctx, j); err != nil {
			failed++
			continue
		}
		signed++
	}
	return signed, failed, ctx.Err()
}

func (p *Platform) evidenceSign(ctx context.Context, j *store.Job) error {
	_, err := p.SignHead(ctx, j.Tenant)
	return err
}

// ErrNoSigner: the process has no head-signing keys (the web tier).
var ErrNoSigner = errors.New("no head-signing keys in this process")

// SignHead signs the tenant's chain as it is now and stores the head. A
// tenant with no records has nothing to sign.
func (p *Platform) SignHead(ctx context.Context, tenant string) (*store.Head, error) {
	if p.Heads == nil {
		return nil, ErrNoSigner
	}
	// Stage 6: the audit log's head goes into the chain first, so this
	// signature covers it too.
	if err := p.anchorAudit(ctx, tenant); err != nil {
		return nil, err
	}
	seq, hash, err := p.DB.LastEvidence(ctx, tenant)
	if err != nil || seq == 0 {
		return nil, err
	}
	k1, k2, err := p.recordKeys(ctx)
	if err != nil {
		return nil, err
	}
	h := evidence.Head{Schema: evidence.HeadSchema, Tenant: tenant, Seq: seq, Hash: hex.EncodeToString(hash[:]), At: p.now().UTC().Truncate(time.Second)}
	sh, err := evidence.SignHead(ctx, h, p.Heads.P384, p.Heads.MLDSA)
	if err != nil {
		return nil, fmt.Errorf("signing the head: %w", err)
	}
	ec, _ := p.Heads.P384.Public().(*ecdsa.PublicKey)
	if ec == nil {
		return nil, errors.New("the P-384 signer has no ECDSA public key")
	}
	if err := evidence.VerifyHeadSignatures(sh, ec, p.Heads.MLDSAPub); err != nil {
		return nil, fmt.Errorf("the signed head does not verify with the recorded keys: %w", err)
	}
	head := store.Head{SignedHead: sh, KeyP384: k1, KeyMLDSA: k2}
	if err := p.DB.SaveHead(ctx, tenant, head); err != nil {
		return nil, err
	}
	return &head, nil
}

// recordKeys stores the two public keys (once) and returns their
// fingerprints.
func (p *Platform) recordKeys(ctx context.Context) (string, string, error) {
	var fps [2]string
	for i, k := range []struct {
		pub      any
		alg, arn string
	}{{p.Heads.P384.Public(), "ECDSA-P384", p.Heads.P384Key}, {p.Heads.MLDSAPub, "ML-DSA-65", p.Heads.MLDSAKey}} {
		pemb, err := evidence.PublicPEM(k.pub)
		if err != nil {
			return "", "", err
		}
		fps[i] = evidence.KeyFingerprint(pemb)
		if err := p.DB.PutEvidenceKey(ctx, store.EvidenceKey{Fingerprint: fps[i], Alg: k.alg, KMSKey: k.arn, PEM: string(pemb)}); err != nil {
			return "", "", err
		}
	}
	return fps[0], fps[1], nil
}

// RequestExport queues an export to the evidence bucket.
func (p *Platform) RequestExport(ctx context.Context, tenant, by string) error {
	_, err := p.DB.Enqueue(ctx, tenant, "evidence.export", tenant+"/"+p.now().UTC().Format(time.RFC3339Nano), exportPayload{by})
	return err
}

// evidenceExport signs a fresh head and writes the export under it to the
// evidence bucket.
func (p *Platform) evidenceExport(ctx context.Context, j *store.Job) error {
	var pl exportPayload
	json.Unmarshal(j.Payload, &pl)
	if p.Exports == nil {
		return errors.New("no evidence bucket configured")
	}
	h, err := p.SignHead(ctx, j.Tenant)
	if err != nil {
		return err
	}
	if h == nil {
		return nil // nothing recorded yet
	}
	z, err := p.ExportZip(ctx, j.Tenant, *h)
	if err != nil {
		return err
	}
	key := fmt.Sprintf("exports/%s/%s-%d.zip", j.Tenant, h.Head.At.Format("20060102T150405Z"), h.Head.Seq)
	if err := p.Exports.Put(ctx, key, z); err != nil {
		return err
	}
	_, err = p.DB.AddExport(ctx, j.Tenant, store.Export{HeadAt: h.Head.At, Seq: h.Head.Seq, ObjectKey: key, Bytes: int64(len(z)), RequestedBy: orDash(pl.By)})
	return err
}

// ExportZip builds an export for a signed head from the database: the
// records it covers, the head, the two public keys, the CBOM now, and
// verify.py. The web tier builds the same archive for a download.
func (p *Platform) ExportZip(ctx context.Context, tenant string, h store.Head) ([]byte, error) {
	entries, err := p.DB.Chain(ctx, tenant, h.Head.Seq)
	if err != nil {
		return nil, err
	}
	if len(entries) != h.Head.Seq {
		return nil, fmt.Errorf("head names %d records, %d stored", h.Head.Seq, len(entries))
	}
	lines := make([][]byte, len(entries))
	for i, e := range entries {
		lines[i] = e.Line
	}
	k1, err := p.DB.EvidenceKeyByFingerprint(ctx, h.KeyP384)
	if err != nil {
		return nil, err
	}
	k2, err := p.DB.EvidenceKeyByFingerprint(ctx, h.KeyMLDSA)
	if err != nil {
		return nil, err
	}
	ec, ml, err := evidence.PublicKeys([]byte(k1.PEM), []byte(k2.PEM))
	if err != nil {
		return nil, err
	}
	// An export that does not verify is not handed out.
	if err := evidence.Verify(lines, h.SignedHead, ec, ml); err != nil {
		return nil, fmt.Errorf("export does not verify: %w", err)
	}
	bom, err := p.CBOM(ctx, tenant, tenant)
	if err != nil {
		return nil, err
	}
	var cb bytes.Buffer
	enc := json.NewEncoder(&cb)
	enc.SetIndent("", "  ")
	enc.Encode(bom)
	files := evidence.Files(lines, h.SignedHead, []byte(k1.PEM), []byte(k2.PEM), cb.Bytes())
	files["keys.txt"] = []byte(fmt.Sprintf("ecdsa_p384.pem  SHA-256 %s  (KMS %s)\nml_dsa_65.pem   SHA-256 %s  (KMS %s)\n"+
		"Compare these with the fingerprints published on the trust page before relying on a verification.\n",
		k1.Fingerprint, k1.KMSKey, k2.Fingerprint, k2.KMSKey))
	top := fmt.Sprintf("evidence-%s-%d", strings.SplitN(tenant, "-", 2)[0], h.Head.Seq)
	return evidence.Zip(top, files, h.Head.At)
}
