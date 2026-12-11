package deploykey

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/fakegh"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
)

func keygen(t *testing.T, typ, bits string) string {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	p := filepath.Join(t.TempDir(), "k")
	args := []string{"-q", "-t", typ, "-N", "", "-f", p}
	if bits != "" {
		args = append(args, "-b", bits)
	}
	if out, err := exec.Command(bin, args...).CombinedOutput(); err != nil {
		t.Logf("ssh-keygen -t %s: %s", typ, strings.TrimSpace(string(out)))
		return ""
	}
	b, _ := os.ReadFile(p + ".pub")
	return strings.TrimSpace(string(b))
}

func TestDescribe(t *testing.T) {
	for _, c := range []struct {
		typ, bits, want string
		n               int
	}{{"rsa", "1024", "ssh-rsa", 1024}, {"rsa", "3072", "ssh-rsa", 3072}, {"ecdsa", "256", "ecdsa-sha2-nistp256", 256}, {"ed25519", "", "ssh-ed25519", 256}, {"dsa", "", "ssh-dss", 1024}} {
		k := keygen(t, c.typ, c.bits)
		if k == "" {
			continue // this OpenSSH no longer generates the type
		}
		typ, n, err := Describe(k)
		if err != nil || typ != c.want || n != c.n {
			t.Errorf("%s: %s %d %v", c.typ, typ, n, err)
		}
	}
	if _, _, err := Describe("ssh-ed25519 AAAAC3NzaC1yc2E="); err == nil {
		t.Error("mismatched type accepted")
	}
}

func TestReplace(t *testing.T) {
	appKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	gh := fakegh.New("1", &appKey.PublicKey)
	defer gh.Close()
	gh.Insts[7] = &fakegh.Installation{ID: 7, Account: "acme", Repos: map[string]bool{},
		Perms: map[string]string{"contents": "read", "metadata": "read", "administration": "write"}}
	gh.AddRepo(7, "acme", "deploy", map[string]string{"README": "x"})
	old := keygen(t, "rsa", "1024")
	ro := keygen(t, "ed25519", "")
	gh.Repos["acme/deploy"].DeployKeys = []fakegh.DeployKey{{ID: 100, Key: old, Title: "ci (2019)", ReadOnly: false}, {ID: 101, Key: ro, Title: "mirror", ReadOnly: true}}
	b := &ghapp.Broker{AppID: "1", Signer: ghapp.LocalSigner{Key: appKey}, Base: gh.TS.URL, HTTP: gh.TS.Client()}
	ctx := context.Background()
	// Listing without administration:read is refused by GitHub's rules.
	noAdmin := b.Client(ghapp.ScanScope(7, "deploy"))
	if _, err := Inventory(ctx, noAdmin, "acme", "deploy"); !ghapp.IsStatus(err, 403) {
		t.Fatalf("listing without administration: %v", err)
	}
	read := b.Client(ghapp.Scope{Installation: 7, Repos: []string{"deploy"}, Permissions: map[string]string{"administration": "read", "metadata": "read"}})
	fs, err := Inventory(ctx, read, "acme", "deploy")
	if err != nil || len(fs) != 2 || fs[0].Status != "replace-now" || fs[0].Priority != -1 || fs[1].Status != "keep" {
		t.Fatalf("%v %+v", err, fs)
	}
	write := b.Client(ghapp.Scope{Installation: 7, Repos: []string{"deploy"}, Permissions: map[string]string{"administration": "write", "metadata": "read"}})
	newPub := keygen(t, "ed25519", "")
	r, err := Add(ctx, write, "acme", "deploy", Key{ID: 100, Key: old}, newPub, "ci (2027)")
	if err != nil || len(gh.Repos["acme/deploy"].DeployKeys) != 3 {
		t.Fatalf("add: %v", err)
	}
	if gh.Repos["acme/deploy"].DeployKeys[2].ReadOnly {
		t.Fatal("access changed")
	}
	if _, err := Finish(ctx, write, "acme", "deploy", r, false); err == nil {
		t.Fatal("old key deleted before the pipeline was confirmed")
	}
	if r, err = Finish(ctx, write, "acme", "deploy", r, true); err != nil || r.Stage != "done" || len(gh.Repos["acme/deploy"].DeployKeys) != 2 {
		t.Fatalf("finish: %v %+v", err, r)
	}
	if _, err := Add(ctx, write, "acme", "deploy", Key{ID: 101}, newPub, "again"); !ghapp.IsStatus(err, 422) {
		t.Fatalf("duplicate key: %v", err)
	}
}
