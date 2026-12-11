package s3obj

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awssig"
)

// The signatures match botocore's S3SigV4Auth for the same requests.
func TestSignaturesMatchBotocore(t *testing.T) {
	var f struct {
		Generator string
		Cases     []struct {
			Name, Method, URL, Body, Token string
			Headers                        map[string]string
			AccessKey                      string `json:"access_key"`
			SecretKey                      string `json:"secret_key"`
			AmzDate                        string `json:"amz_date"`
			Authorization                  string
		}
	}
	b, _ := os.ReadFile("testdata/s3_botocore.json")
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) != 2 {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		var got string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Get("Authorization")
		}))
		now, _ := time.Parse("20060102T150405Z", c.AmzDate)
		// The test server stands in for the bucket's host; the signature
		// covers the real host name, which the request carries.
		cl := &Client{Creds: awssig.Static{AccessKeyID: c.AccessKey, SecretAccessKey: c.SecretKey, SessionToken: c.Token}, Region: "us-east-1",
			Now: func() time.Time { return now }, HTTP: &http.Client{Transport: hostRewrite{srv.URL}}}
		bucket := strings.TrimPrefix(strings.Split(c.URL, ".s3.")[0], "https://")
		key := strings.SplitN(strings.TrimPrefix(c.URL, "https://"), "/", 2)[1]
		var err error
		if c.Method == "GET" {
			_, err = cl.Get(context.Background(), bucket, key)
		} else {
			err = cl.Put(context.Background(), bucket, key, []byte(c.Body), c.Headers["Content-Type"])
		}
		srv.Close()
		if err != nil || got != c.Authorization {
			t.Errorf("%s: %v\n got  %s\n want %s", c.Name, err, got, c.Authorization)
		}
	}
}

// hostRewrite sends requests to the test server but keeps the Host header.
type hostRewrite struct{ target string }

func (h hostRewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Host = r.URL.Host
	r2.URL.Scheme, r2.URL.Host = "http", strings.TrimPrefix(h.target, "http://")
	return http.DefaultTransport.RoundTrip(r2)
}

func TestGetPut(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case "PUT":
			b, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = b
		case "GET":
			b, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Write(b)
		}
	}))
	defer srv.Close()
	c := &Client{Creds: awssig.Static{AccessKeyID: "A", SecretAccessKey: "S"}, Region: "us-east-1", HTTP: srv.Client(),
		Endpoint: func(string) string { return srv.URL }}
	ctx := context.Background()
	if _, err := c.Get(ctx, "b", "runs/latest/rows.json"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := c.Put(ctx, "b", "runs/latest/rows.json", []byte("[]"), "application/json"); err != nil {
		t.Fatal(err)
	}
	if b, err := c.Get(ctx, "b", "runs/latest/rows.json"); err != nil || string(b) != "[]" {
		t.Fatal(string(b), err)
	}
	if err := c.Put(ctx, "b", "runs/a b?.json", nil, ""); err == nil {
		t.Fatal("key needing escapes accepted")
	}
}
