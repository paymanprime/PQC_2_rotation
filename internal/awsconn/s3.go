package awsconn

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Reading a customer's load-balancer connection logs (Stage 3, Section
// 6.2): the role the customer created for us may be given s3:ListBucket
// and s3:GetObject on the logs' prefix. Requests are virtual-hosted on
// AWS's endpoint, path-style on another (a test fake).

var emptySHA = func() string { h := sha256.Sum256(nil); return hex.EncodeToString(h[:]) }()

func (c *Client) s3URL(region, bucket, key string) string {
	parts := strings.Split(key, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	path := "/" + strings.Join(parts, "/")
	if key == "" {
		path = "/"
	}
	if ep := c.Endpoint("s3", region); ep != DefaultEndpoint("s3", region) {
		return strings.TrimSuffix(ep, "/") + "/" + url.PathEscape(bucket) + strings.TrimSuffix(path, "/")
	}
	return "https://" + bucket + ".s3." + region + ".amazonaws.com" + path
}

func (c *Client) s3Get(ctx context.Context, region, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Amz-Content-Sha256", emptySHA)
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	creds, err := c.Credentials(ctx)
	if err != nil {
		return nil, err
	}
	Sign(req, nil, creds, region, "s3", now())
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("s3 GET: %d %s", resp.StatusCode, strings.TrimSpace(string(data[:min(len(data), 300)])))
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("s3 object larger than %d bytes", limit)
	}
	return data, nil
}

// Object is one key in a listing.
type Object struct {
	Key  string `xml:"Key"`
	Size int64  `xml:"Size"`
}

// ListObjects lists the keys under prefix that sort after `after`, in key
// order, at most max of them.
func (c *Client) ListObjects(ctx context.Context, region, bucket, prefix, after string, max int) ([]Object, error) {
	var out []Object
	token := ""
	for len(out) < max {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}, "max-keys": {fmt.Sprint(min(1000, max-len(out)))}}
		if token != "" {
			q.Set("continuation-token", token)
		} else if after != "" {
			q.Set("start-after", after)
		}
		data, err := c.s3Get(ctx, region, c.s3URL(region, bucket, "")+"?"+q.Encode(), 8<<20)
		if err != nil {
			return out, err
		}
		var r struct {
			Contents  []Object `xml:"Contents"`
			Truncated bool     `xml:"IsTruncated"`
			Next      string   `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(data, &r); err != nil {
			return out, err
		}
		out = append(out, r.Contents...)
		if !r.Truncated || r.Next == "" {
			break
		}
		token = r.Next
	}
	return out, nil
}

// GetObject returns an object's content, gunzipped when the key ends in
// .gz (load-balancer logs are delivered compressed), at most limit bytes
// either way.
func (c *Client) GetObject(ctx context.Context, region, bucket, key string, limit int64) ([]byte, error) {
	data, err := c.s3Get(ctx, region, c.s3URL(region, bucket, key), limit)
	if err != nil || !strings.HasSuffix(key, ".gz") {
		return data, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("%s: more than %d bytes uncompressed", key, limit)
	}
	return out, nil
}

// For returns a client acting as the customer's role.
func (c *Client) For(ctx context.Context, roleARN, externalID, session string) (*Client, error) {
	creds, err := c.AssumeRole(ctx, "us-east-1", roleARN, externalID, session)
	if err != nil {
		return nil, err
	}
	return &Client{Creds: creds, HTTP: c.HTTP, Now: c.Now, Endpoint: c.Endpoint}, nil
}
