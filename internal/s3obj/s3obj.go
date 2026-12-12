// Package s3obj reads and writes single S3 objects with requests signed by
// internal/awssig: just enough for the deadline-day sweep task to fetch its
// target list and store its results without an SDK.
package s3obj

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awssig"
)

// ErrNotFound is returned for a missing object.
var ErrNotFound = errors.New("s3: no such object")

type Client struct {
	Creds    awssig.Provider
	Region   string
	HTTP     *http.Client
	Endpoint func(bucket string) string // default https://BUCKET.s3.REGION.amazonaws.com; tests point it elsewhere
	Now      func() time.Time
}

func (c *Client) url(bucket, key string) (string, error) {
	if bucket == "" || strings.ContainsAny(bucket, "/?#") {
		return "", fmt.Errorf("s3: bad bucket name %q", bucket)
	}
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-", r)) {
			return "", fmt.Errorf("s3: key %q: only letters, digits and / . _ - are used here", key)
		}
	}
	base := "https://" + bucket + ".s3." + c.Region + ".amazonaws.com"
	if c.Endpoint != nil {
		base = c.Endpoint(bucket)
	}
	return base + "/" + strings.TrimPrefix(key, "/"), nil
}

func (c *Client) do(ctx context.Context, method, bucket, key string, body []byte, contentType string) ([]byte, error) {
	return c.doHeaders(ctx, method, bucket, key, body, contentType, nil)
}

func (c *Client) doHeaders(ctx context.Context, method, bucket, key string, body []byte, contentType string, extra map[string]string) ([]byte, error) {
	u, err := c.url(bucket, key)
	if err != nil {
		return nil, err
	}
	creds, err := c.Creds.Get(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	sum := sha256.Sum256(body)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:])) // S3 requires the payload hash, and it is signed
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	awssig.Sign(req, body, creds, c.Region, "s3", now())
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("s3: %s %s: HTTP %d", method, (&url.URL{Path: key}).String(), resp.StatusCode)
	}
	return data, nil
}

// Get returns an object's content, or ErrNotFound.
func (c *Client) Get(ctx context.Context, bucket, key string) ([]byte, error) {
	return c.do(ctx, "GET", bucket, key, nil, "")
}

// Put stores an object.
func (c *Client) Put(ctx context.Context, bucket, key string, body []byte, contentType string) error {
	_, err := c.do(ctx, "PUT", bucket, key, body, contentType)
	return err
}

// PutWithHeaders stores an object with extra headers, signed with the
// request: Content-MD5 for a bucket with Object Lock, which refuses a PUT
// without an integrity header.
func (c *Client) PutWithHeaders(ctx context.Context, bucket, key string, body []byte, contentType string, headers map[string]string) error {
	_, err := c.doHeaders(ctx, "PUT", bucket, key, body, contentType, headers)
	return err
}
