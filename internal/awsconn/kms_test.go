package awsconn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/fakeaws"
	"github.com/paymanprime/rotation_pqc/internal/fakegh"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
)

// TestKMSSignedAppToken has the token broker sign its JWT through KMS and
// spend it at (fake) GitHub, which verifies it with the app's public key.
func TestKMSSignedAppToken(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	fa := fakeaws.New()
	defer fa.Close()
	fa.Keys["arn:aws:kms:us-east-1:999988887777:key/app"] = key
	gh := fakegh.New("12345", &key.PublicKey)
	defer gh.Close()
	gh.Insts[7] = &fakegh.Installation{ID: 7, Account: "acme", Repos: map[string]bool{}, Perms: map[string]string{"contents": "read", "metadata": "read"}}
	gh.AddRepo(7, "acme", "infra", map[string]string{"README": "x"})
	signer := KMSSigner{C: &Client{Creds: Credentials{AccessKeyID: "ASIABROKER", SecretAccessKey: "x", SessionToken: "t"}, HTTP: fa.Client(),
		Endpoint: func(string, string) string { return fa.URL }}, Region: "us-east-1", KeyID: "arn:aws:kms:us-east-1:999988887777:key/app"}
	b := &ghapp.Broker{AppID: "12345", Signer: signer, Base: gh.TS.URL, HTTP: gh.TS.Client()}
	var repo struct{ Name string }
	if err := b.Client(ghapp.ScanScope(7, "infra")).Do(context.Background(), http.MethodGet, "/repos/acme/infra", nil, &repo); err != nil || repo.Name != "infra" {
		t.Fatal(err, repo)
	}
	// A wrong key id is refused by KMS, and the error reaches the caller.
	bad := signer
	bad.KeyID = "arn:aws:kms:us-east-1:999988887777:key/other"
	if _, err := ghapp.AppJWT(context.Background(), "12345", time.Now(), bad); err == nil {
		t.Fatal("unknown key signed")
	}
}
