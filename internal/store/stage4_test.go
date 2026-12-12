package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/evidence"
	"github.com/paymanprime/rotation_pqc/internal/pgtest"
)

// TestEvidenceChainInDatabase appends a Go-built chain through the
// application role. PostgreSQL recomputes every hash; a record that skips
// a number, links to the wrong record or carries a wrong hash is refused,
// and the application cannot update or delete.
func TestEvidenceChainInDatabase(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	tenant, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	c := &evidence.Chain{Tenant: tenant}
	t0 := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		c.Append("change.closed", t0.Add(time.Duration(i)*time.Hour), map[string]any{"n": i})
	}
	tx, err := pg.App.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
		t.Fatal(err)
	}
	insert := func(seq int, prev, hash [32]byte, line []byte) error {
		_, err := tx.Exec(`SAVEPOINT s`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO evidence_record (tenant_id, seq, kind, ref, at, line, prev, hash) VALUES ($1, $2, 'change.closed', $3, now(), $4, $5, $6)`,
			tenant, seq, fmt.Sprintf("raw/%d/%x", seq, hash[:4]), line, prev[:], hash[:])
		if err != nil {
			tx.Exec(`ROLLBACK TO SAVEPOINT s`)
		}
		return err
	}
	var prev [32]byte
	for i, l := range c.Lines {
		if i == 3 { // attacks against record 4 before the real one goes in
			bad := evidence.Seal(prev, append([]byte{}, l...))
			bad[0] ^= 1
			e1 := insert(5, prev, c.Hashes[i], l)
			e2 := insert(4, c.Hashes[0], evidence.Seal(c.Hashes[0], l), l)
			e3 := insert(4, prev, bad, l)
			for _, e := range []error{e1, e2, e3} {
				if e == nil {
					t.Fatal("database accepted a broken link")
				}
				t.Logf("refused: %s", e.Error()[strings.Index(e.Error(), "evidence:"):])
			}
		}
		if err := insert(i+1, prev, c.Hashes[i], l); err != nil {
			t.Fatalf("record %d: %v", i+1, err)
		}
		if h := sha256.Sum256(append(prev[:], l...)); h != c.Hashes[i] {
			t.Fatal("Go's Seal is not SHA-256(prev || line)")
		}
		prev = c.Hashes[i]
	}
	for _, q := range []string{`UPDATE evidence_record SET kind = 'x' WHERE seq = 1`, `DELETE FROM evidence_record WHERE seq = 5`} {
		tx.Exec(`SAVEPOINT q`)
		if _, err := tx.Exec(q); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("%s: %v", q, err)
		}
		tx.Exec(`ROLLBACK TO SAVEPOINT q`)
	}
	tx.Rollback()
	var n int
	pg.App.QueryRow(`SELECT count(*) FROM evidence_record`).Scan(&n)
	if n != 0 {
		t.Fatalf("app sees %d records without a tenant set", n)
	}
}

// TestAppendEvidence exercises the store's writer: the genesis record
// anchors earlier bundles, a ref is written once, concurrent writers all
// land in one unbroken chain, state changes and their records commit
// together, and the chain read back verifies with both signatures.
func TestAppendEvidence(t *testing.T) {
	pg := pgtest.Start(t)
	ctx := context.Background()
	d := &DB{SQL: pg.App}
	tenant, _ := d.RegisterInstallation(ctx, 1, "acme", 1)
	other, _ := d.RegisterInstallation(ctx, 2, "globex", 2)
	d.UpsertRepos(ctx, tenant, []Repo{{ID: 10, Installation: 1, FullName: "acme/web", DefaultBranch: "main"}})
	now := time.Date(2027, 6, 1, 9, 0, 0, 0, time.UTC)
	d.SaveScan(ctx, tenant, 10, "abc", []Finding{{FID: "f1", Surface: "tls", Rule: "r", Client: "nginx", Location: json.RawMessage(`{}`), Status: "change"}}, now)
	fs, _ := d.Queue(ctx, tenant)
	cid, err := d.SaveChange(ctx, tenant, Change{FindingID: fs[0].ID, Template: "kex/nginx", Branch: "autopilot/f1", Status: "verified", Results: json.RawMessage(`[]`), Files: json.RawMessage(`[]`)})
	if err != nil {
		t.Fatal(err)
	}
	// A Stage 2 bundle written before the chain began, still open.
	if err := d.SaveEvidence(ctx, tenant, Evidence{ChangeID: cid, Record: json.RawMessage(`{"schema":"x"}`), Digest: "d1", ProbeHost: "www.acme.example"}); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := d.ChainKinds(ctx, tenant); total != 0 {
		t.Fatalf("an open bundle wrote %d records", total)
	}
	// It closes: change.closed, after the genesis record that lists it.
	closed := now.Add(time.Hour)
	if err := d.SaveEvidence(ctx, tenant, Evidence{ChangeID: cid, Record: json.RawMessage(`{"schema":"x","outcome":"pass"}`), Digest: "d2",
		ProbeHost: "www.acme.example", Probes: 1, Outcome: "pass", ClosedAt: &closed}); err != nil {
		t.Fatal(err)
	}
	// Saved again (a retried job): no second record.
	d.SaveEvidence(ctx, tenant, Evidence{ChangeID: cid, Record: json.RawMessage(`{"schema":"x","outcome":"pass"}`), Digest: "d2", Outcome: "pass", ClosedAt: &closed})
	kinds, total, _ := d.ChainKinds(ctx, tenant)
	if total != 2 || kinds[Genesis] != 1 || kinds["change.closed"] != 1 {
		t.Fatalf("records %v", kinds)
	}
	g, _ := d.Chain(ctx, tenant, 1)
	if !strings.Contains(string(g[0].Line), `"digest":"d1"`) || !strings.Contains(string(g[0].Line), cid) {
		t.Fatalf("genesis does not list the earlier bundle: %s", g[0].Line)
	}

	// Concurrent writers: 8 goroutines, 5 records each, one chain.
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if _, err := d.AppendEvidence(ctx, tenant, "playbook.step", fmt.Sprintf("w%d/%d", w, i), now, map[string]any{"w": w, "i": i}); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	// A rotation stage and a canary decision commit with their records.
	rid, _ := d.NewRotation(ctx, tenant, "ssh-host-key", 10, "bastion", json.RawMessage(`{}`), "alice")
	r, _ := d.RotationByID(ctx, tenant, rid)
	r.Stage, r.State = 1, "running"
	if err := d.UpdateRotation(ctx, tenant, r, 0, RotationEvent{At: now, By: "alice", Text: "stage 1"}); err != nil {
		t.Fatal(err)
	}
	r.State = "waiting" // same stage, not finished: no record
	d.UpdateRotation(ctx, tenant, r, 1)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	kinds, total, _ = d.ChainKinds(ctx, tenant)
	if kinds["playbook.step"] != 40 || kinds["rotation.stage"] != 1 || total != 43 {
		t.Fatalf("records %v (%d)", kinds, total)
	}

	// The other tenant's chain is its own, starting at 1.
	if seq, err := d.AppendEvidence(ctx, other, "playbook.step", "x", now, map[string]any{}); err != nil || seq != 2 {
		t.Fatalf("other tenant: seq %d, %v", seq, err)
	}

	// Read back, sign, verify with Go (both signatures) and store the head.
	entries, _ := d.Chain(ctx, tenant, 0)
	var lines [][]byte
	for i, e := range entries {
		if e.Seq != i+1 {
			t.Fatalf("gap at %d", i+1)
		}
		lines = append(lines, e.Line)
	}
	last := entries[len(entries)-1]
	head := evidence.Head{Schema: evidence.HeadSchema, Tenant: tenant, Seq: last.Seq, Hash: hex.EncodeToString(last.Hash[:]), At: now.Add(24 * time.Hour)}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	sh, err := evidence.SignHead(ctx, head, p384, evidence.LocalMLDSA{Key: ml})
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.Verify(lines, sh, &p384.PublicKey, ml.PublicKey()); err != nil {
		t.Fatal(err)
	}
	k1, k2 := key(t, d, &p384.PublicKey, "ECDSA-P384"), key(t, d, ml.PublicKey(), "ML-DSA-65")
	if err := d.SaveHead(ctx, tenant, Head{SignedHead: sh, KeyP384: k1, KeyMLDSA: k2}); err != nil {
		t.Fatal(err)
	}
	bad := sh
	bad.Head.Hash = strings.Repeat("00", 32)
	bad.Head.At = bad.Head.At.Add(time.Hour)
	if err := d.SaveHead(ctx, tenant, Head{SignedHead: bad, KeyP384: k1, KeyMLDSA: k2}); err == nil {
		t.Fatal("a head that does not match the chain was stored")
	}
	hs, _ := d.Heads(ctx, tenant, 0)
	if len(hs) != 1 || hs[0].Head != sh.Head {
		t.Fatalf("heads %+v", hs)
	}
	if err := evidence.Verify(lines, hs[0].SignedHead, &p384.PublicKey, ml.PublicKey()); err != nil {
		t.Fatalf("stored head: %v", err)
	}
	ts, _ := d.TenantsForSigning(ctx)
	if len(ts) != 2 {
		t.Fatalf("tenants for signing %v", ts)
	}

	// The app role cannot delete; the purge crossing point refuses while
	// an installation is live, and removes the chain once none is.
	if _, err := d.AppendEvidence(ctx, tenant, "x", "y", now, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.App.Exec(`SELECT purge_evidence($1)`, tenant); err == nil || !strings.Contains(err.Error(), "still has an installation") {
		t.Fatalf("purge with a live installation: %v", err)
	}
	d.MarkDeleted(ctx, tenant, 1, now)
	if ok, err := d.PurgeTenant(ctx, tenant); err != nil || !ok {
		t.Fatalf("purge: %v %v", ok, err)
	}
	if _, total, _ := d.ChainKinds(ctx, other); total != 2 {
		t.Fatalf("the other tenant lost records: %d", total)
	}
	var left int
	otx, _ := pg.Owner.BeginTx(ctx, nil)
	otx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenant)
	otx.QueryRow(`SELECT count(*) FROM evidence_record`).Scan(&left)
	otx.Rollback()
	if left != 0 {
		t.Fatalf("%d records left after purge", left)
	}
}

func key(t *testing.T, d *DB, pub any, alg string) string {
	pemb, err := evidence.PublicPEM(pub)
	if err != nil {
		t.Fatal(err)
	}
	fp := evidence.KeyFingerprint(pemb)
	if err := d.PutEvidenceKey(context.Background(), EvidenceKey{Fingerprint: fp, Alg: alg, KMSKey: "test", PEM: string(pemb)}); err != nil {
		t.Fatal(err)
	}
	return fp
}
