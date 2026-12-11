package platform

import (
	"bytes"
	"context"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/fakeaws"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/scantask"
)

// TestFargateSandbox runs a scan through the dispatcher: the archive goes
// up through a presigned URL, the task (here a goroutine running the real
// scantask code) reads it and writes its result through presigned URLs,
// and the dispatcher reads the result back. The result must equal an
// in-process scan of the same archive.
func TestFargateSandbox(t *testing.T) {
	fa := fakeaws.New()
	defer fa.Close()
	fa.Run = func(env map[string]string) int {
		if err := scantask.Main(context.Background(), scantask.FromEnviron(func(k string) string { return env[k] }), http.DefaultClient); err != nil {
			return 1
		}
		return 0
	}
	sb := &Fargate{AWS: &awsconn.Client{Creds: awsconn.Credentials{AccessKeyID: "AKIDDISPATCH", SecretAccessKey: "x"}, HTTP: fa.Client(),
		Endpoint: func(string, string) string { return fa.Server.URL }},
		Region: "us-east-1", Cluster: "scan", TaskDefinition: "autopilot-scan:7", Container: "scan", Subnets: []string{"subnet-a"},
		Bucket: "autopilot-scan-prod", HTTP: http.DefaultClient, Poll: 20 * time.Millisecond, Timeout: time.Minute,
		URL: func(_, k string, _ time.Duration) string { return fa.ObjectURL(k) }}
	var archive bytes.Buffer
	cmd := exec.Command("tar", "-czf", "-", "--transform", "s,^,acme-infra-0123abc/,", "-C", "../collect/testdata/repo", ".")
	cmd.Stdout = &archive
	if err := cmd.Run(); err != nil {
		t.Skip("tar:", err)
	}
	in := scanjob.Input{Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), Margin: 7 * 24 * time.Hour}
	got, err := sb.Scan(context.Background(), archive.Bytes(), in)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := scanjob.Run(bytes.NewReader(archive.Bytes()), in)
	var g, w bytes.Buffer
	scanjob.Encode(&g, got)
	scanjob.Encode(&w, want)
	if g.String() != w.String() || len(got.Findings) < 10 {
		t.Fatalf("sandbox result differs from in-process (%d vs %d findings)", len(got.Findings), len(want.Findings))
	}
	if fa.TaskCount() != 1 || len(fa.Objects) != 2 {
		t.Fatalf("tasks %d, objects %d", fa.TaskCount(), len(fa.Objects))
	}
	// A failing task is an error, not an empty result.
	fa.Run = func(map[string]string) int { return 1 }
	if _, err := sb.Scan(context.Background(), archive.Bytes(), in); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("failed task: %v", err)
	}
}
