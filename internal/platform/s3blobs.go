package platform

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/awssig"
)

// S3Blobs keeps a change's new file contents under blobs/ in the scan
// bucket, whose lifecycle rule deletes objects after one day: a change not
// turned into a pull request by then is planned again from a fresh scan.
type S3Blobs struct {
	AWS    *awsconn.Client
	Region string
	Bucket string
	HTTP   *http.Client
	URL    func(method, key string, exp time.Duration) string // tests
}

func (s *S3Blobs) url(ctx context.Context, method, key string) string {
	if s.URL != nil {
		return s.URL(method, key, time.Minute)
	}
	c, _ := s.AWS.Credentials(ctx)
	return awssig.Presign(c, method, s.Region, s.Bucket, key, time.Minute, time.Now())
}

func (s *S3Blobs) Put(ctx context.Context, key string, b []byte) error {
	req, _ := http.NewRequestWithContext(ctx, "PUT", s.url(ctx, "PUT", "blobs/"+key), bytes.NewReader(b))
	req.ContentLength = int64(len(b))
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("blob put: %d", resp.StatusCode)
	}
	return nil
}

func (s *S3Blobs) Get(ctx context.Context, key string) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", s.url(ctx, "GET", "blobs/"+key), nil)
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("blob get: %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}
