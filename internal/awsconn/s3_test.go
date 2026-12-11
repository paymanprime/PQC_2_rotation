package awsconn

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/fakeaws"
)

// TestConnectionLogs reads a customer's load-balancer connection logs as
// the customer's role: listing after a key, in pages, and gunzipping.
func TestConnectionLogs(t *testing.T) {
	fa := fakeaws.New()
	defer fa.Close()
	fa.Trust("arn:aws:iam::111122223333:role/autopilot", "ext-1")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("line one\nline two\n"))
	zw.Close()
	logs := map[string][]byte{}
	for i := 0; i < 5; i++ {
		logs[fmt.Sprintf("conn/AWSLogs/111122223333/elasticloadbalancing/eu-west-1/2027/04/01/f%02d.log.gz", i)] = gz.Bytes()
	}
	logs["other/x"] = []byte("no")
	fa.Buckets["acme-alb-logs"] = logs
	ours := &Client{Creds: Credentials{AccessKeyID: "AKID", SecretAccessKey: "x"}, HTTP: fa.Client(), Endpoint: func(string, string) string { return fa.URL }}
	ctx := context.Background()
	if _, err := ours.ListObjects(ctx, "eu-west-1", "acme-alb-logs", "conn/", "", 10); err == nil {
		t.Fatal("our own credentials read the customer's bucket")
	}
	c, err := ours.For(ctx, "arn:aws:iam::111122223333:role/autopilot", "ext-1", "autopilot-canary")
	if err != nil {
		t.Fatal(err)
	}
	all, err := c.ListObjects(ctx, "eu-west-1", "acme-alb-logs", "conn/", "", 3)
	if err != nil || len(all) != 3 || !strings.HasSuffix(all[2].Key, "f02.log.gz") {
		t.Fatalf("first page: %+v %v", all, err)
	}
	rest, err := c.ListObjects(ctx, "eu-west-1", "acme-alb-logs", "conn/", all[2].Key, 100)
	if err != nil || len(rest) != 2 {
		t.Fatalf("after %s: %+v %v", all[2].Key, rest, err)
	}
	b, err := c.GetObject(ctx, "eu-west-1", "acme-alb-logs", rest[0].Key, 1<<20)
	if err != nil || string(b) != "line one\nline two\n" {
		t.Fatalf("object: %q %v", b, err)
	}
	if _, err := c.GetObject(ctx, "eu-west-1", "acme-alb-logs", rest[0].Key, 5); err == nil {
		t.Fatal("an object over the limit was read")
	}
	real := &Client{Endpoint: DefaultEndpoint}
	if u := real.s3URL("eu-west-1", "acme-alb-logs", "a/b c.gz"); u != "https://acme-alb-logs.s3.eu-west-1.amazonaws.com/a/b%20c.gz" {
		t.Fatalf("virtual-hosted URL: %s", u)
	}
}
