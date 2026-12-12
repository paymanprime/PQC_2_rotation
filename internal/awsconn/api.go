package awsconn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"errors"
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

// KMSMLDSA is a crypto.Signer whose private key is an ML_DSA_65 (or 44, 87)
// key in KMS. x509.CreateCertificate passes the whole to-be-signed
// certificate, since ML-DSA signs messages, not digests; KMS signs up to
// 4,096 bytes as a RAW message with ML_DSA_SHAKE_256 and an empty context,
// which is what crypto/x509 verifies. A runner certificate with an
// ML-DSA-65 key is about 2,300 bytes to be signed.
type KMSMLDSA struct {
	C      *Client
	Region string
	KeyID  string
	Pub    *mldsa.PublicKey
}

// MaxRawMessage is the largest message KMS signs as RAW.
const MaxRawMessage = 4096

func (k KMSMLDSA) Public() crypto.PublicKey { return k.Pub }

func (k KMSMLDSA) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, fmt.Errorf("ML-DSA signs the message itself, not a %v digest", opts.HashFunc())
	}
	if o, ok := opts.(*mldsa.Options); ok && o != nil && o.Context != "" {
		return nil, errors.New("KMS signs with an empty ML-DSA context only")
	}
	if len(message) > MaxRawMessage {
		return nil, fmt.Errorf("message of %d bytes: KMS signs at most %d bytes as RAW", len(message), MaxRawMessage)
	}
	var out struct{ Signature []byte }
	err := k.C.JSON(context.Background(), "kms", k.Region, "TrentService.Sign", map[string]any{
		"KeyId": k.KeyID, "Message": message, "MessageType": "RAW", "SigningAlgorithm": "ML_DSA_SHAKE_256"}, &out)
	return out.Signature, err
}

// SignMessage signs a whole message with context: the evidence head's
// ML-DSA-65 signature (Stage 4). A canonical head is about 200 bytes.
func (k KMSMLDSA) SignMessage(ctx context.Context, msg []byte) ([]byte, error) {
	if len(msg) > MaxRawMessage {
		return nil, fmt.Errorf("message of %d bytes: KMS signs at most %d bytes as RAW", len(msg), MaxRawMessage)
	}
	var out struct{ Signature []byte }
	err := k.C.JSON(ctx, "kms", k.Region, "TrentService.Sign", map[string]any{
		"KeyId": k.KeyID, "Message": msg, "MessageType": "RAW", "SigningAlgorithm": "ML_DSA_SHAKE_256"}, &out)
	return out.Signature, err
}

// KMSPublicKey reads a KMS key's public key.
func KMSPublicKey(ctx context.Context, c *Client, region, keyID string) (crypto.PublicKey, error) {
	var out struct{ PublicKey []byte }
	if err := c.JSON(ctx, "kms", region, "TrentService.GetPublicKey", map[string]any{"KeyId": keyID}, &out); err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(out.PublicKey)
}

// KMSCASigner returns the signer for an asymmetric KMS key, chosen by the
// key's type: ML-DSA, or ECDSA P-384.
func KMSCASigner(ctx context.Context, c *Client, region, keyID string) (crypto.Signer, error) {
	pub, err := KMSPublicKey(ctx, c, region, keyID)
	if err != nil {
		return nil, err
	}
	switch p := pub.(type) {
	case *mldsa.PublicKey:
		return KMSMLDSA{C: c, Region: region, KeyID: keyID, Pub: p}, nil
	case *ecdsa.PublicKey:
		if p.Curve.Params().Name != "P-384" {
			return nil, fmt.Errorf("%s: ECDSA on %s; the runner CA uses P-384", keyID, p.Curve.Params().Name)
		}
		return KMSECDSA{C: c, Region: region, KeyID: keyID, Pub: p}, nil
	}
	return nil, fmt.Errorf("%s: a %T key cannot be the runner CA", keyID, pub)
}
