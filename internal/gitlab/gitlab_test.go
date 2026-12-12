package gitlab

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/fakegl"
	"github.com/paymanprime/rotation_pqc/internal/fetch"
)

const nginxBefore = "http {\n    ssl_ecdh_curve X25519:prime256v1;\n}\n"
const nginxAfter = "http {\n    ssl_ecdh_curve ?X25519MLKEM768/X25519:prime256v1;\n}\n"

func setup(t *testing.T) (*fakegl.Server, *Client) {
	t.Helper()
	gl := fakegl.New("glpat-test")
	t.Cleanup(gl.Close)
	gl.AddProject("acme/edge", map[string]string{"etc/nginx/nginx.conf": nginxBefore, ".gitlab-ci.yml": "test:\n  script: [make test]\n", "README.md": "edge\n"})
	c := &Client{Base: gl.URL(), HTTP: http.DefaultClient, UserAgent: "autopilot-test", MaxWait: time.Minute,
		Token: func(context.Context) (string, string, error) { return "glpat-test", "private", nil }}
	return gl, c
}

func req() ChangeRequest {
	return ChangeRequest{Project: "acme/edge", Branch: "autopilot/c-41", Title: "Offer hybrid post-quantum key exchange",
		Body: "Verified by Rotation Autopilot.", CommitMessage: "nginx: hybrid group first",
		Files:  []FileChange{{Path: "etc/nginx/nginx.conf", Before: nginxBefore, After: nginxAfter}},
		Status: &Status{Name: "Rotation Autopilot verification", State: "success", Description: "V1 and V8 pass"}}
}

func TestOpenChange(t *testing.T) {
	gl, c := setup(t)
	ctx := context.Background()
	p := gl.Projects["acme/edge"]

	o, err := OpenChange(ctx, c, req())
	if err != nil {
		t.Fatal(err)
	}
	got := p.Commits[p.Branches["autopilot/c-41"]]
	if !o.MRCreated || o.MR != 1 || got.Files["etc/nginx/nginx.conf"] != nginxAfter || got.Parents[0] != o.BaseSHA {
		t.Fatalf("opened %+v", o)
	}
	if len(p.Statuses) != 1 || p.Statuses[0].SHA != o.CommitSHA || p.Statuses[0].State != "success" {
		t.Fatalf("status %+v", p.Statuses)
	}
	t.Logf("first: commit %s.. on %s, MR !%d; calls %v", o.CommitSHA[:8], o.Branch, o.MR, gl.Mutations)

	// A retry writes no commit and opens no second merge request.
	r2 := req()
	r2.PriorCommit, r2.Status = o.CommitSHA, nil
	n := len(gl.Mutations)
	o2, err := OpenChange(ctx, c, r2)
	if err != nil || o2.CommitSHA != o.CommitSHA || o2.MRCreated || len(gl.Mutations) != n {
		t.Fatalf("retry: %+v %v; mutations %v", o2, err, gl.Mutations[n:])
	}

	// The default branch moves: the product rebuilds its own branch on it.
	gl.Push("acme/edge", "main", map[string]string{"README.md": "edge, documented\n"})
	o3, err := OpenChange(ctx, c, r2)
	if err != nil || o3.CommitSHA == o.CommitSHA || p.Commits[o3.CommitSHA].Parents[0] != p.Branches["main"] {
		t.Fatalf("rebuild: %+v %v", o3, err)
	}

	// A person commits to the branch: the product leaves it alone.
	gl.Push("acme/edge", "autopilot/c-41", map[string]string{"etc/nginx/nginx.conf": nginxAfter + "# reviewed\n"})
	r4 := req()
	r4.PriorCommit = o3.CommitSHA
	if _, err := OpenChange(ctx, c, r4); !errors.Is(err, ErrHuman) {
		t.Fatalf("human commit: %v", err)
	}

	// The file changed on the default branch since the plan: stale.
	gl.Push("acme/edge", "main", map[string]string{"etc/nginx/nginx.conf": "http {\n    ssl_ecdh_curve X25519;\n}\n"})
	r5 := req()
	r5.Branch = "autopilot/c-42"
	if _, err := OpenChange(ctx, c, r5); !errors.Is(err, ErrStale) {
		t.Fatalf("stale: %v", err)
	}

	// CI configuration is never proposed, and the default branch never written.
	r6 := req()
	r6.Branch = "autopilot/c-43"
	r6.Files = []FileChange{{Path: ".gitlab-ci.yml", Before: "test:\n  script: [make test]\n", After: "x"}}
	if _, err := OpenChange(ctx, c, r6); !errors.Is(err, ErrCI) {
		t.Fatalf("ci: %v", err)
	}
	r7 := req()
	r7.Branch = "main"
	if _, err := OpenChange(ctx, c, r7); err == nil {
		t.Fatal("wrote the default branch")
	}
	for _, m := range gl.Mutations {
		if strings.Contains(m, "merge") && strings.Contains(m, "/merge") && !strings.HasSuffix(m, "merge_requests") {
			t.Fatalf("merged: %s", m)
		}
	}
}

func TestRateLimitAndAuth(t *testing.T) {
	gl, c := setup(t)
	gl.Throttle = 2
	var slept []time.Duration
	c.Sleep = func(d time.Duration) { slept = append(slept, d) }
	var meta struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := c.Do(context.Background(), "GET", "/projects/"+P("acme/edge"), nil, &meta); err != nil || meta.DefaultBranch != "main" {
		t.Fatal(err)
	}
	if len(slept) != 2 || slept[0] != 2*time.Second {
		t.Fatalf("slept %v", slept)
	}
	c.Token = func(context.Context) (string, string, error) { return "wrong", "bearer", nil }
	if err := c.Do(context.Background(), "GET", "/projects/"+P("acme/edge"), nil, nil); !IsStatus(err, 401) {
		t.Fatal(err)
	}
}

func TestArchiveThroughSandboxExtractor(t *testing.T) {
	gl, c := setup(t)
	sha := gl.Projects["acme/edge"].Branches["main"]
	rc, err := c.Archive(context.Background(), "acme/edge", sha, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	dir := t.TempDir()
	rep, err := fetch.Extract(rc, dir, fetch.Default)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "etc/nginx/nginx.conf"))
	if string(b) != nginxBefore {
		t.Fatalf("extracted %q; report %+v", b, rep)
	}
	t.Logf("archive: %d files, %d bytes, top-level directory stripped", rep.Files, rep.Bytes)
}

func TestWebhookVerification(t *testing.T) {
	keyA, keyB := make([]byte, 24), make([]byte, 24)
	rand.Read(keyA)
	rand.Read(keyB)
	tokA := "whsec_" + base64.StdEncoding.EncodeToString(keyA)
	k, err := SigningKey(tokA)
	if err != nil || !bytes.Equal(k, keyA) {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"object_kind":"push","project":{"path_with_namespace":"acme/edge"}}`)
	ts := strconv.FormatInt(now.Unix(), 10)
	signed := func(key []byte, id, ts string, b []byte) http.Header {
		h := http.Header{}
		h.Set("Webhook-Id", id)
		h.Set("Webhook-Timestamp", ts)
		h.Set("Webhook-Signature", Sign(key, id, ts, b))
		return h
	}
	hook := Hook{SigningKeys: [][]byte{keyB, keyA}} // during rotation both verify
	cases := []struct {
		name string
		h    Hook
		hdr  http.Header
		body []byte
		want error
	}{
		{"signed", hook, signed(keyA, "msg_1", ts, body), body, nil},
		{"body changed after signing", hook, signed(keyA, "msg_1", ts, body), append([]byte{}, append(body[:len(body)-1], ' ', '}')...), ErrSignature},
		{"id changed", hook, func() http.Header { h := signed(keyA, "msg_1", ts, body); h.Set("Webhook-Id", "msg_2"); return h }(), body, ErrSignature},
		{"replayed after ten minutes", hook, signed(keyA, "msg_1", strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10), body), body, ErrStaleTime},
		{"wrong key", Hook{SigningKeys: [][]byte{keyB}}, signed(keyA, "msg_1", ts, body), body, ErrSignature},
		{"unsigned but hook has a key", hook, http.Header{"X-Gitlab-Token": {"old-secret"}}, body, ErrUnsigned},
		{"legacy token", Hook{LegacyTokens: []string{"old-secret"}}, http.Header{"X-Gitlab-Token": {"old-secret"}}, body, nil},
		{"legacy token wrong", Hook{LegacyTokens: []string{"old-secret"}}, http.Header{"X-Gitlab-Token": {"guess"}}, body, ErrToken},
		{"nothing", Hook{LegacyTokens: []string{"old-secret"}}, http.Header{}, body, ErrNoProof},
	}
	for _, c := range cases {
		err := c.h.Verify(c.hdr, c.body, now)
		t.Logf("%-32s %v", c.name, err)
		if !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func FuzzWebhookHeaders(f *testing.F) {
	key := []byte("0123456789abcdef0123")
	f.Add("msg_1", "1800000000", "v1,AAAA v2,BBBB", []byte("{}"))
	f.Add("", "x", ",,,", []byte(nil))
	f.Fuzz(func(t *testing.T, id, ts, sig string, body []byte) {
		h := http.Header{}
		h.Set("Webhook-Id", id)
		h.Set("Webhook-Timestamp", ts)
		h.Set("Webhook-Signature", sig)
		err := Hook{SigningKeys: [][]byte{key}}.Verify(h, body, time.Unix(1_800_000_000, 0))
		if err == nil && sig != Sign(key, id, ts, body) && !strings.Contains(sig, Sign(key, id, ts, body)) {
			t.Fatalf("accepted a signature it did not make: %q", sig)
		}
	})
}

var _ = io.EOF
