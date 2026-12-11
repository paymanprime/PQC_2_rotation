package ghapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/fakegh"
)

var (
	keyOnce sync.Once
	appKey  *rsa.PrivateKey
)

func key(t *testing.T) *rsa.PrivateKey {
	keyOnce.Do(func() { appKey, _ = rsa.GenerateKey(rand.Reader, 2048) })
	return appKey
}

func setup(t *testing.T) (*fakegh.Server, *Broker) {
	k := key(t)
	gh := fakegh.New("12345", &k.PublicKey)
	t.Cleanup(gh.Close)
	gh.Insts[7] = &fakegh.Installation{ID: 7, Account: "acme", Repos: map[string]bool{},
		Perms: map[string]string{"contents": "write", "pull_requests": "write", "checks": "write", "metadata": "read"}}
	gh.AddRepo(7, "acme", "infra", map[string]string{
		"letsencrypt/renewal/api.example.com.conf": "[renewalparams]\nkey_type = ecdsa\nelliptic_curve = secp256r1\n",
		"scripts/renew-lego.sh*":                   "#!/bin/sh\nlego --key-type ec256 renew\n",
		".github/workflows/ci.yml":                 "on: push\n",
	})
	gh.AddRepo(7, "acme", "other", map[string]string{"README": "x\n"})
	b := &Broker{AppID: "12345", Signer: LocalSigner{k}, Base: gh.TS.URL, HTTP: gh.TS.Client()}
	return gh, b
}

// GitHub's own example for X-Hub-Signature-256.
func TestSignatureVector(t *testing.T) {
	secret := []byte("It's a Secret to Everybody")
	h := "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
	if !VerifySignature([][]byte{secret}, []byte("Hello, World!"), h) {
		t.Fatal("documented vector does not verify")
	}
	if VerifySignature([][]byte{secret}, []byte("Hello, World?"), h) || VerifySignature([][]byte{secret}, []byte("Hello, World!"), "sha1=00") {
		t.Fatal("bad input verified")
	}
}

func TestReceiver(t *testing.T) {
	seen := map[string]bool{}
	var got []Event
	rc := &Receiver{Secrets: [][]byte{[]byte("new"), []byte("old")}, MaxBody: 1 << 10,
		FirstSeen: func(_ context.Context, d string) (bool, error) { first := !seen[d]; seen[d] = true; return first, nil },
		Enqueue:   func(_ context.Context, e Event) error { got = append(got, e); return nil }}
	post := func(body, secret, delivery string) int {
		req := httptest.NewRequest("POST", "/github/webhook", strings.NewReader(body))
		m := hmacHex([]byte(secret), []byte(body))
		req.Header.Set("X-Hub-Signature-256", "sha256="+m)
		req.Header.Set("X-GitHub-Delivery", delivery)
		req.Header.Set("X-GitHub-Event", "push")
		w := httptest.NewRecorder()
		rc.ServeHTTP(w, req)
		return w.Code
	}
	if c := post(`{"ref":"refs/heads/main"}`, "new", "d1"); c != 202 {
		t.Fatalf("valid: %d", c)
	}
	if c := post(`{"ref":"refs/heads/main"}`, "old", "d2"); c != 202 {
		t.Fatalf("previous secret during rotation: %d", c)
	}
	if c := post(`{"ref":"refs/heads/main"}`, "new", "d1"); c != 202 || len(got) != 2 {
		t.Fatalf("redelivery must be accepted but processed once: %d, %d events", c, len(got))
	}
	if c := post(`{}`, "wrong", "d3"); c != 401 {
		t.Fatalf("bad signature: %d", c)
	}
	if c := post(strings.Repeat("x", 2000), "new", "d4"); c != 413 {
		t.Fatalf("oversized: %d", c)
	}
}

func TestBrokerScopes(t *testing.T) {
	gh, b := setup(t)
	ctx := context.Background()
	scan, err := b.Token(ctx, ScanScope(7, "infra"))
	if err != nil || scan.Permissions["contents"] != "read" || len(scan.Repos) != 1 {
		t.Fatalf("scan token: %+v %v", scan, err)
	}
	again, _ := b.Token(ctx, ScanScope(7, "infra"))
	if again.Value != scan.Value || b.Issued != 1 {
		t.Fatal("token not reused from cache")
	}
	// A scan token cannot write, and cannot see another repository.
	c := b.Client(ScanScope(7, "infra"))
	err = c.Do(ctx, "POST", "/repos/acme/infra/git/blobs", map[string]string{"content": "", "encoding": "base64"}, nil)
	if !IsStatus(err, 403) {
		t.Fatalf("scan token wrote a blob: %v", err)
	}
	if err := c.Do(ctx, "GET", "/repos/acme/other", nil, nil); !IsStatus(err, 404) {
		t.Fatalf("scan token for infra saw other: %v", err)
	}
	// Asking for a repository outside the installation, or for more than was granted, fails.
	if _, err := b.Token(ctx, ScanScope(7, "elsewhere")); err == nil {
		t.Fatal("token for a repository outside the installation")
	}
	if _, err := b.Token(ctx, Scope{7, []string{"infra"}, map[string]string{"administration": "write"}}); err == nil {
		t.Fatal("token with an ungranted permission")
	}
	// Near expiry, the broker fetches a new token.
	b.Now = func() time.Time { return time.Now().Add(55 * time.Minute) }
	gh.Now = b.Now
	fresh, err := b.Token(ctx, ScanScope(7, "infra"))
	if err != nil || fresh.Value == scan.Value {
		t.Fatalf("expected a new token near expiry: %v", err)
	}
}

// TestAPIVersion: every request names the version, the default unless the
// broker is told otherwise, and a version GitHub does not know is refused.
func TestAPIVersion(t *testing.T) {
	gh, b := setup(t)
	ctx := context.Background()
	if err := b.Client(ScanScope(7, "infra")).Do(ctx, "GET", "/repos/acme/infra", nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, v := range gh.Versions {
		if v != DefaultAPIVersion {
			t.Fatalf("sent %q", v)
		}
	}
	old := &Broker{AppID: b.AppID, Signer: b.Signer, Base: b.Base, HTTP: b.HTTP, APIVersion: "2022-11-28"}
	if err := old.Client(ScanScope(7, "infra")).Do(ctx, "GET", "/repos/acme/infra", nil, nil); err != nil {
		t.Fatalf("the previous version is still supported: %v", err)
	}
	if v := gh.Versions[len(gh.Versions)-1]; v != "2022-11-28" {
		t.Fatalf("sent %q", v)
	}
	bad := &Broker{AppID: b.AppID, Signer: b.Signer, Base: b.Base, HTTP: b.HTTP, APIVersion: "2031-01-01"}
	if err := bad.Client(ScanScope(7, "infra")).Do(ctx, "GET", "/repos/acme/infra", nil, nil); !IsStatus(err, 400) {
		t.Fatalf("unknown version: %v", err)
	}
}

func TestJWTChecks(t *testing.T) {
	_, b := setup(t)
	// The nine-minute JWT, back-dated a minute, is inside GitHub's ten-minute window.
	if _, err := b.Token(context.Background(), ScanScope(7, "infra")); err != nil {
		t.Fatal(err)
	}
	// A JWT signed by another key is refused.
	_, b2 := setup(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	b2.Signer = LocalSigner{other}
	if _, err := b2.Token(context.Background(), ScanScope(7, "infra")); !IsStatus(err, 401) {
		t.Fatalf("foreign key: %v", err)
	}
	// So is one whose lifetime exceeds ten minutes.
	_, b3 := setup(t)
	defer func(d time.Duration) { JWTLifetime = d }(JWTLifetime)
	JWTLifetime = 11 * time.Minute
	if _, err := b3.Token(context.Background(), ScanScope(7, "infra")); !IsStatus(err, 401) {
		t.Fatalf("eleven-minute JWT: %v", err)
	}
}

func change(before string) ChangeRequest {
	return ChangeRequest{Owner: "acme", Repo: "infra", Branch: "autopilot/c-0001",
		Title: "Use RSA 3072 for api.example.com", Body: "why and how", CommitMessage: "autopilot: key type for api.example.com",
		Files: []FileChange{
			{Path: "letsencrypt/renewal/api.example.com.conf", Before: before,
				After: "[renewalparams]\nkey_type = rsa\nrsa_key_size = 3072\nelliptic_curve = secp256r1\n"},
			{Path: "scripts/renew-lego.sh", Before: "#!/bin/sh\nlego --key-type ec256 renew\n", After: "#!/bin/sh\nlego --key-type rsa3072 renew\n"},
		},
		Check: &CheckRun{Name: "Rotation Autopilot verification", Conclusion: "success", Title: "V1, V7, V8 pass", Summary: "ok"}}
}

const before = "[renewalparams]\nkey_type = ecdsa\nelliptic_curve = secp256r1\n"

func TestOpenChange(t *testing.T) {
	gh, b := setup(t)
	ctx := context.Background()
	c := b.Client(ChangeScope(7, "infra"))
	var slept []time.Duration
	c.Sleep = func(d time.Duration) { slept = append(slept, d) }
	gh.SecondaryEvery = 4 // every fourth mutation hits a secondary limit once

	o, err := OpenChange(ctx, c, change(before))
	if err != nil {
		t.Fatal(err)
	}
	repo := gh.Repos["acme/infra"]
	files := repo.Flatten(repo.Ref("autopilot/c-0001"))
	if !strings.Contains(files["letsencrypt/renewal/api.example.com.conf"], "rsa_key_size = 3072") ||
		files[".github/workflows/ci.yml"] != "on: push\n" {
		t.Fatalf("branch content wrong: %v", files)
	}
	if repo.ModeOf(o.CommitSHA, "scripts/renew-lego.sh") != "100755" {
		t.Fatal("executable bit lost")
	}
	if repo.Ref("main") != o.BaseSHA {
		t.Fatal("default branch moved")
	}
	if !o.PRCreated || len(repo.PRs) != 1 || len(repo.Checks) != 1 || repo.Checks[0].HeadSHA != o.CommitSHA {
		t.Fatalf("pull request or check run missing: %+v", o)
	}
	if len(slept) == 0 {
		t.Fatal("secondary limit not honoured")
	}

	// A retry with the prior commit makes no new commit and no second PR.
	req := change(before)
	req.PriorCommit = o.CommitSHA
	gh.SecondaryEvery = 0
	o2, err := OpenChange(ctx, c, req)
	if err != nil || o2.CommitSHA != o.CommitSHA || o2.PRCreated || len(repo.PRs) != 1 {
		t.Fatalf("retry not idempotent: %+v %v", o2, err)
	}

	// The default branch changed under the change: stale, nothing written.
	n := len(gh.Requests)
	if _, err := OpenChange(ctx, c, change("something else")); !errors.Is(err, ErrStale) {
		t.Fatalf("stale: %v", err)
	}
	for _, r := range gh.Requests[n:] {
		if !strings.HasPrefix(r, "GET") {
			t.Fatalf("stale change wrote: %s", r)
		}
	}

	// A person pushed to the branch: the app leaves it alone.
	gh.PushHuman("acme/infra", "autopilot/c-0001", "notes.txt", "mine")
	if _, err := OpenChange(ctx, c, req); !errors.Is(err, ErrHuman) {
		t.Fatalf("human commit: %v", err)
	}

	// Workflow files are never proposed.
	w := change(before)
	w.Branch = "autopilot/c-0002"
	w.Files = []FileChange{{Path: ".github/workflows/ci.yml", Before: "on: push\n", After: "on: [push]\n"}}
	if _, err := OpenChange(ctx, c, w); !errors.Is(err, ErrWorkflow) {
		t.Fatalf("workflow: %v", err)
	}
	// The default branch is never the target.
	d := change(before)
	d.Branch = "main"
	if _, err := OpenChange(ctx, c, d); err == nil {
		t.Fatal("default branch accepted")
	}
}

func TestTarballRedirectDropsToken(t *testing.T) {
	gh, b := setup(t)
	c := b.Client(ScanScope(7, "infra"))
	c.HTTP = &http.Client{} // plain client: follow the redirect to "localhost"
	rc, err := c.GetRaw(context.Background(), "/repos/acme/infra/tarball/main", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(rc)
	rc.Close()
	if len(data) < 100 || !bytes.Equal(data[:2], []byte{0x1f, 0x8b}) {
		t.Fatalf("not a gzip stream: %d bytes", len(data))
	}
	for _, r := range gh.Requests {
		if r == "AUTH-FORWARDED" {
			t.Fatal("installation token sent to the archive host")
		}
	}
}

func TestOAuth(t *testing.T) {
	gh, _ := setup(t)
	gh.Users[501] = "alice"
	gh.UserInsts[501] = []int64{7}
	o := OAuth{ClientID: "Iv1.x", ClientSecret: "shh", WebBase: gh.TS.URL, APIBase: gh.TS.URL, HTTP: gh.TS.Client()}
	ctx := context.Background()
	code := gh.NewCode(501)
	tok, err := o.Exchange(ctx, code, "https://app.example.com/callback")
	if err != nil || tok.ExpiresIn != 28800 {
		t.Fatalf("exchange: %+v %v", tok, err)
	}
	id, err := o.Identify(ctx, tok)
	if err != nil || id.Login != "alice" || len(id.Installations) != 1 || id.Installations[0] != 7 {
		t.Fatalf("identify: %+v %v", id, err)
	}
	if _, err := o.Exchange(ctx, code, "x"); err == nil {
		t.Fatal("code accepted twice")
	}
}
