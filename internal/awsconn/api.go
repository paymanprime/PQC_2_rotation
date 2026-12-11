package awsconn

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
)

// JSON calls an AWS JSON 1.1 API (KMS, ECS, ACM): POST / with the
// operation in X-Amz-Target.
func (c *Client) JSON(ctx context.Context, service, region, target string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	data, err := c.do(ctx, "POST", service, region, "/", nil, map[string]string{
		"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": target}, body)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// KMSSigner signs the GitHub App's JWTs with a key held in KMS: the
// private key was imported once and cannot be exported, so no process of
// ours ever holds it. Only the token broker's role may call kms:Sign on it.
type KMSSigner struct {
	C      *Client
	Region string
	KeyID  string // key ARN or alias ARN
}

func (k KMSSigner) SignRS256(ctx context.Context, digest []byte) ([]byte, error) {
	var out struct{ Signature []byte }
	err := k.C.JSON(ctx, "kms", k.Region, "TrentService.Sign", map[string]any{
		"KeyId": k.KeyID, "Message": digest, "MessageType": "DIGEST", "SigningAlgorithm": "RSASSA_PKCS1_V1_5_SHA_256"}, &out)
	return out.Signature, err
}

// KMSECDSA is a crypto.Signer whose private key is an ECC_NIST_P384 key in
// KMS: the runner CA. x509.CreateCertificate calls Sign with a SHA-384
// digest; KMS returns the DER signature crypto/x509 expects.
type KMSECDSA struct {
	C      *Client
	Region string
	KeyID  string
	Pub    crypto.PublicKey // from GetPublicKey, fetched once at start
}

func (k KMSECDSA) Public() crypto.PublicKey { return k.Pub }

func (k KMSECDSA) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA384 {
		return nil, fmt.Errorf("runner CA signs with SHA-384 only, not %v", opts.HashFunc())
	}
	var out struct{ Signature []byte }
	err := k.C.JSON(context.Background(), "kms", k.Region, "TrentService.Sign", map[string]any{
		"KeyId": k.KeyID, "Message": digest, "MessageType": "DIGEST", "SigningAlgorithm": "ECDSA_SHA_384"}, &out)
	return out.Signature, err
}
