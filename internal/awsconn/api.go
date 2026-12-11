package awsconn

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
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

// Presign returns a SigV4 query-signed S3 URL (virtual-hosted style) valid
// for expires. The URL is the only thing the sandbox receives: it can read
// one archive and write one result, and nothing else.
func Presign(c Credentials, method, region, bucket, key string, expires time.Duration, now time.Time) string {
	amz := now.UTC().Format("20060102T150405Z")
	day := amz[:8]
	host := bucket + ".s3." + region + ".amazonaws.com"
	path := "/" + escape(key, false)
	scope := day + "/" + region + "/s3/aws4_request"
	q := url.Values{
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {c.AccessKeyID + "/" + scope},
		"X-Amz-Date":          {amz},
		"X-Amz-Expires":       {strconv.Itoa(int(expires.Seconds()))},
		"X-Amz-SignedHeaders": {"host"},
	}
	if c.SessionToken != "" {
		q.Set("X-Amz-Security-Token", c.SessionToken)
	}
	canonQuery := canonicalQuery(q)
	canon := strings.Join([]string{method, path, canonQuery, "host:" + host + "\n", "host", "UNSIGNED-PAYLOAD"}, "\n")
	toSign := "AWS4-HMAC-SHA256\n" + amz + "\n" + scope + "\n" + hexSHA([]byte(canon))
	k := hmacSHA([]byte("AWS4"+c.SecretAccessKey), day)
	k = hmacSHA(k, region)
	k = hmacSHA(k, "s3")
	k = hmacSHA(k, "aws4_request")
	return "https://" + host + path + "?" + canonQuery + "&X-Amz-Signature=" + hex.EncodeToString(hmacSHA(k, toSign))
}

func canonicalQuery(q url.Values) string {
	var keys []string
	for k := range q {
		keys = append(keys, k)
	}
	sortStrings(keys)
	var parts []string
	for _, k := range keys {
		for _, v := range q[k] {
			parts = append(parts, escape(k, true)+"="+escape(v, true))
		}
	}
	return strings.Join(parts, "&")
}
