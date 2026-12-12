package auditlog

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/pqhpke"
)

func sample(t *testing.T, n int) *Log {
	l := New("t-acme")
	t0 := time.Date(2028, 2, 1, 9, 0, 0, 0, time.UTC)
	acts := []Event{
		{Actor{"user", "alice@acme.example"}, "auth.signin", "", "198.51.100.7", nil},
		{Actor{"scim", "entra"}, "scim.user_deactivated", "user:bob", "", map[string]any{"sessions_ended": 2}},
		{Actor{"support", "staff:B"}, "support.access", "finding:f-81", "", map[string]any{"ticket": "SUP-1042", "reason": "customer asked"}},
		{Actor{"system", "kms"}, "cmk.key_unavailable", "key:arn:aws:kms:us-east-1:111122223333:key/k1", "", nil},
	}
	for i := 0; i < n; i++ {
		if err := l.Record(t0.Add(time.Duration(i)*time.Minute), acts[i%len(acts)]); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func TestRecordAndPage(t *testing.T) {
	l := sample(t, 250)
	if err := l.Record(time.Now(), Event{Actor{"user", "x"}, "made.up", "", "", nil}); err == nil {
		t.Fatal("unknown action accepted")
	}
	var seen int
	cursor := ""
	for pages := 0; ; pages++ {
		evs, next, err := l.Page(cursor, 100)
		if err != nil {
			t.Fatal(err)
		}
		seen += len(evs)
		if pages == 0 {
			l.Record(time.Now(), Event{Actor{"user", "late"}, "auth.signin", "", "", nil}) // appended while paging
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if seen != 251 {
		t.Fatalf("paged %d events, want 251 (none lost or repeated while appending)", seen)
	}
	for _, c := range []string{"v1.-1", "v2.10", "v1.9999", "abc"} {
		if _, _, err := l.Page(c, 10); err == nil {
			t.Errorf("cursor %q accepted", c)
		}
	}
}

func TestEncryptedExport(t *testing.T) {
	l := sample(t, 40)
	k, _ := pqhpke.GenerateKey()
	blob, m, err := l.Export(11, 30, k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	plain, err := pqhpke.Suite{AEAD: pqhpke.AEADAES256GCM}.Open(k, []byte(m.Info), nil, blob)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(plain, []byte("\n")), []byte("\n"))
	if err := VerifyLines(m, lines); err != nil {
		t.Fatal(err)
	}
	// Edits, removals and reordering are caught.
	edited := append([][]byte{}, lines...)
	edited[5] = bytes.Replace(edited[5], []byte("t-acme"), []byte("t-acmf"), 1)
	dropped := append(append([][]byte{}, lines[:3]...), lines[4:]...)
	swapped := append([][]byte{}, lines...)
	swapped[1], swapped[2] = swapped[2], swapped[1]
	for name, ls := range map[string][][]byte{"edited": edited, "dropped": dropped, "swapped": swapped} {
		if VerifyLines(m, ls) == nil {
			t.Errorf("%s run verified", name)
		}
	}
	// The batch is bound to its tenant and range.
	if _, err := (pqhpke.Suite{AEAD: pqhpke.AEADAES256GCM}).Open(k, []byte(strings.Replace(m.Info, "|11|", "|12|", 1)), nil, blob); err == nil {
		t.Fatal("batch opened under another range")
	}
	// The customer opens it with Python's cryptography alone.
	if exec.Command("python3", "-I", "-c", "from cryptography.hazmat.primitives import hpke").Run() == nil {
		dir := t.TempDir()
		mj, _ := json.Marshal(m)
		os.WriteFile(filepath.Join(dir, "manifest.json"), mj, 0o600)
		os.WriteFile(filepath.Join(dir, "batch.hpke"), blob, 0o600)
		out, err := exec.Command("python3", "-I", "testdata/audit_decrypt.py", hex.EncodeToString(k.Seed()), filepath.Join(dir, "manifest.json"), filepath.Join(dir, "batch.hpke")).CombinedOutput()
		if err != nil || !strings.HasPrefix(string(out), "OK 20 events 11..30") {
			t.Fatalf("python: %v %s", err, out)
		}
		t.Logf("customer-side check: %s", strings.TrimSpace(string(out)))
	}
	t.Logf("batch of 20 events: %d bytes plaintext, %d bytes encrypted (%d of overhead)", len(plain), len(blob), len(blob)-len(plain))
}

// TestLineAndOpen: Line builds the same bytes Record appends (the database
// writer uses Line), and Open does what the customer's script does.
func TestLineAndOpen(t *testing.T) {
	l := New("t-acme")
	at := time.Date(2027, 11, 2, 9, 0, 0, 0, time.UTC)
	var prev [32]byte
	for i := 1; i <= 5; i++ {
		e := Event{Actor: Actor{Kind: "user", ID: "dana@acme.example"}, Action: "auth.signin", IP: "198.51.100.7"}
		if err := l.Record(at, e); err != nil {
			t.Fatal(err)
		}
		line, h, err := Line("t-acme", i, prev, at, e)
		if err != nil || string(line) != string(l.chain.Lines[i-1]) || h != l.chain.Hashes[i-1] {
			t.Fatalf("event %d: Line differs from Record", i)
		}
		prev = h
	}
	if _, _, err := Line("t-acme", 6, prev, at, Event{Actor: Actor{Kind: "user", ID: "x"}, Action: "sso.renamed"}); err == nil {
		t.Fatal("an action off the list was accepted")
	}
	k, _ := pqhpke.GenerateKey()
	blob, m, err := l.Export(2, 5, k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	lines, err := Open(k.Seed(), m, blob)
	if err != nil || len(lines) != 4 {
		t.Fatalf("open: %d lines, %v", len(lines), err)
	}
	other, _ := pqhpke.GenerateKey()
	if _, err := Open(other.Seed(), m, blob); err == nil {
		t.Fatal("opened with another key")
	}
	m2 := m
	m2.Tenant = "t-other"
	if _, err := Open(k.Seed(), m2, blob); err == nil {
		t.Fatal("a manifest naming another tenant was accepted")
	}
	if _, _, err := ExportBatch("t-acme", 2, prev, l.chain.Lines[1:5], k.PublicKey()); err == nil {
		t.Fatal("a run that does not link to prev was sealed")
	}
}
