package awssig

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestSigV4MatchesBotocore checks the signer against signatures produced
// by botocore's SigV4Auth for the same requests: in sigv4_botocore.json
// (written by sigv4_vectors.py) the SES v2 SendEmail call the alerts
// service makes, with and without a session token, a form POST and a query
// GET with escaped values; in sigv4_botocore_connector.json (from the
// Stage 2 package) STS AssumeRole with an ARN in the form body, ACM's JSON
// API with a session token, an ELBv2 query with an escaped ARN and a
// CloudFront REST GET.
func TestSigV4MatchesBotocore(t *testing.T) {
	for _, file := range []string{"testdata/sigv4_botocore.json", "testdata/sigv4_botocore_connector.json"} {
		checkVectors(t, file)
	}
}

func checkVectors(t *testing.T, file string) {
	var f struct {
		Generator string
		Cases     []struct {
			Name, Method, URL, Region, Service, Body string
			AccessKey                                string `json:"access_key"`
			SecretKey                                string `json:"secret_key"`
			Token                                    string
			Headers                                  map[string]string
			AmzDate                                  string `json:"amz_date"`
			Authorization                            string
		}
	}
	b, _ := os.ReadFile(file)
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) != 4 {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		req, _ := http.NewRequest(c.Method, c.URL, strings.NewReader(c.Body))
		for k, v := range c.Headers {
			req.Header.Set(k, v)
		}
		now, _ := time.Parse("20060102T150405Z", c.AmzDate)
		Sign(req, []byte(c.Body), Credentials{AccessKeyID: c.AccessKey, SecretAccessKey: c.SecretKey, SessionToken: c.Token}, c.Region, c.Service, now)
		if got := req.Header.Get("Authorization"); got != c.Authorization {
			t.Errorf("%s:\n got  %s\n want %s", c.Name, got, c.Authorization)
		}
	}
	t.Logf("%s: %d vectors from %s", file, len(f.Cases), f.Generator)
}

func TestContainerCredentials(t *testing.T) {
	var calls atomic.Int32
	exp := time.Date(2027, 1, 11, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"AccessKeyId": "ASIA1", "SecretAccessKey": "s", "Token": "t", "Expiration": exp})
	}))
	defer srv.Close()
	now := exp.Add(-time.Hour)
	p := &Container{HTTP: srv.Client(), URL: srv.URL, Now: func() time.Time { return now }}
	for i := 0; i < 3; i++ {
		if c, err := p.Get(context.Background()); err != nil || c.SessionToken != "t" {
			t.Fatal(c, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("%d fetches for cached credentials", calls.Load())
	}
	now = exp.Add(-4 * time.Minute) // inside the refresh margin
	p.Get(context.Background())
	if calls.Load() != 2 {
		t.Fatal("credentials not refreshed near expiry")
	}
}

func TestFromEnvironment(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if p, err := FromEnvironment(env(map[string]string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc"})); err != nil ||
		p.(*Container).URL != "http://169.254.170.2/v2/credentials/abc" {
		t.Fatal(p, err)
	}
	if _, err := FromEnvironment(env(map[string]string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "@evil.example/x"})); err == nil {
		t.Fatal("relative URI that changes the host accepted")
	}
	if p, err := FromEnvironment(env(map[string]string{"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": "s"})); err != nil || p.(Static).AccessKeyID != "AKID" {
		t.Fatal(p, err)
	}
	if _, err := FromEnvironment(env(nil)); err == nil {
		t.Fatal("no credentials accepted")
	}
}

// TestPresignMatchesBotocore checks S3 presigned URLs against botocore's
// S3SigV4QueryAuth, including a key that needs escaping.
func TestPresignMatchesBotocore(t *testing.T) {
	var f struct {
		Cases []struct {
			Name, Method, Bucket, Key, Region, URL, Token string
			Expires                                       int
			AccessKey                                     string `json:"access_key"`
			SecretKey                                     string `json:"secret_key"`
			AmzDate                                       string `json:"amz_date"`
		}
	}
	b, _ := os.ReadFile("testdata/presign_botocore.json")
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) != 3 {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		now, _ := time.Parse("20060102T150405Z", c.AmzDate)
		got := Presign(Credentials{AccessKeyID: c.AccessKey, SecretAccessKey: c.SecretKey, SessionToken: c.Token}, c.Method, c.Region, c.Bucket, c.Key, time.Duration(c.Expires)*time.Second, now)
		if sig(got) != sig(c.URL) || strings.Split(got, "?")[0] != strings.Split(c.URL, "?")[0] {
			t.Errorf("%s:\n got  %s\n want %s", c.Name, got, c.URL)
		}
	}
}

func sig(u string) string { return u[strings.LastIndex(u, "X-Amz-Signature=")+16:] }
