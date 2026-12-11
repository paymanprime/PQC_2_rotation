// Package ghapp is the GitHub App side of the platform: the app's JWT, the
// installation-token broker, a REST client that respects rate limits,
// webhook verification, and opening a change as a branch, commit, pull
// request and check run through the Git database API.
package ghapp

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// Signer makes an RS256 signature (RSASSA-PKCS1-v1_5 with SHA-256) over a
// digest. In production it is AWS KMS holding the App's private key, imported
// once, so the key is never in a process's memory; in tests, a local key.
type Signer interface {
	SignRS256(ctx context.Context, digest []byte) ([]byte, error)
}

// LocalSigner signs with an in-memory key (tests, local development).
type LocalSigner struct{ Key *rsa.PrivateKey }

func (s LocalSigner) SignRS256(_ context.Context, digest []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(nil, s.Key, crypto.SHA256, digest)
}

// JWTLifetime is how long an app JWT lasts. GitHub accepts at most ten
// minutes; nine leaves room for clock drift.
var JWTLifetime = 9 * time.Minute // a variable only so a test can exceed the limit

// AppJWT returns the JWT that authenticates the app itself: RS256, issued 60
// seconds in the past to absorb clock drift, expiring nine minutes from now.
func AppJWT(ctx context.Context, appID string, now time.Time, s Signer) (string, error) {
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(struct {
		IAT int64  `json:"iat"`
		EXP int64  `json:"exp"`
		ISS string `json:"iss"`
	}{now.Add(-60 * time.Second).Unix(), now.Add(JWTLifetime).Unix(), appID})
	signing := header + "." + enc.EncodeToString(claims)
	d := sha256.Sum256([]byte(signing))
	sig, err := s.SignRS256(ctx, d[:])
	if err != nil {
		return "", fmt.Errorf("signing app JWT: %w", err)
	}
	return signing + "." + enc.EncodeToString(sig), nil
}
