package awsconn

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestSigV4MatchesBotocore checks the signer against signatures produced
// by botocore's SigV4Auth for the same requests (testdata/sigv4_botocore.json):
// a form POST to STS, a JSON POST to ACM with a session token, a query GET to
// ELBv2 and a REST GET to CloudFront with an encoded query value.
func TestSigV4MatchesBotocore(t *testing.T) {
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
	b, _ := os.ReadFile("testdata/sigv4_botocore.json")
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
	t.Logf("%d vectors from %s", len(f.Cases), f.Generator)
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
