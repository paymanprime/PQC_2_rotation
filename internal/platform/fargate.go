package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/awssig"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/scantask"
)

// Fargate runs each scan as a one-off ECS task on Fargate, where every
// task gets its own microVM. The task definition has no task role; the
// dispatcher may pass only the sandbox execution role (which pulls the
// image and writes logs, and is not visible inside the container); the
// subnets have no NAT gateway and no internet gateway route, only an S3
// gateway endpoint whose policy names the scan bucket.
type Fargate struct {
	AWS            *awsconn.Client
	Region         string
	Cluster        string
	TaskDefinition string // family:revision, pinned by the deployment
	Container      string
	Subnets        []string
	SecurityGroups []string
	Bucket         string
	URL            func(method, key string, expires time.Duration) string // presigner; tests replace it
	HTTP           *http.Client
	Poll           time.Duration
	Timeout        time.Duration
	Now            func() time.Time
}

func (f *Fargate) url(method, key string, exp time.Duration) string {
	if f.URL != nil {
		return f.URL(method, key, exp)
	}
	c, _ := f.AWS.Credentials(context.Background())
	return awssig.Presign(c, method, f.Region, f.Bucket, key, exp, time.Now())
}

type ecsTask struct {
	TaskArn       string `json:"taskArn"`
	LastStatus    string `json:"lastStatus"`
	StopCode      string `json:"stopCode"`
	StoppedReason string `json:"stoppedReason"`
	Containers    []struct {
		Name     string `json:"name"`
		ExitCode *int   `json:"exitCode"`
		Reason   string `json:"reason"`
	} `json:"containers"`
}

func (f *Fargate) Scan(ctx context.Context, archive []byte, in scanjob.Input) (scanjob.Result, error) {
	var res scanjob.Result
	b := make([]byte, 12)
	rand.Read(b)
	id := hex.EncodeToString(b)
	prefix := "scan/" + id + "/"
	// Upload the archive through a presigned PUT, as the sandbox will read it.
	req, _ := http.NewRequestWithContext(ctx, "PUT", f.url("PUT", prefix+"archive.tar.gz", 5*time.Minute), bytes.NewReader(archive))
	req.ContentLength = int64(len(archive))
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return res, err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return res, fmt.Errorf("archive upload: %d", resp.StatusCode)
	}
	env := scantask.EnvFor(f.url("GET", prefix+"archive.tar.gz", 15*time.Minute), f.url("PUT", prefix+"result.json", 15*time.Minute), in)
	if len(in.Overrides) > 0 {
		// Files that replace the archive's (the planner's re-scan) are too
		// large for container overrides: they go beside the archive.
		ob, _ := json.Marshal(in.Overrides)
		req, _ := http.NewRequestWithContext(ctx, "PUT", f.url("PUT", prefix+"overrides.json", 5*time.Minute), bytes.NewReader(ob))
		req.ContentLength = int64(len(ob))
		resp, err := f.HTTP.Do(req)
		if err != nil {
			return res, err
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return res, fmt.Errorf("overrides upload: %d", resp.StatusCode)
		}
		env.OverridesURL = f.url("GET", prefix+"overrides.json", 15*time.Minute)
	}
	var run struct {
		Tasks    []ecsTask `json:"tasks"`
		Failures []struct {
			Arn, Reason, Detail string
		} `json:"failures"`
	}
	err = f.AWS.JSON(ctx, "ecs", f.Region, "AmazonEC2ContainerServiceV20141113.RunTask", map[string]any{
		"cluster": f.Cluster, "taskDefinition": f.TaskDefinition, "launchType": "FARGATE", "count": 1,
		"clientToken": id, "startedBy": "autopilot-scan", "propagateTags": "NONE",
		"networkConfiguration": map[string]any{"awsvpcConfiguration": map[string]any{
			"subnets": f.Subnets, "securityGroups": f.SecurityGroups, "assignPublicIp": "DISABLED"}},
		"overrides": map[string]any{"containerOverrides": []map[string]any{{"name": f.Container, "environment": env.Pairs()}}},
	}, &run)
	if err != nil {
		return res, err
	}
	if len(run.Tasks) != 1 {
		return res, fmt.Errorf("RunTask: no task (%v)", run.Failures)
	}
	arn := run.Tasks[0].TaskArn
	deadline := time.Now().Add(f.Timeout)
	for {
		var d struct {
			Tasks []ecsTask `json:"tasks"`
		}
		if err := f.AWS.JSON(ctx, "ecs", f.Region, "AmazonEC2ContainerServiceV20141113.DescribeTasks",
			map[string]any{"cluster": f.Cluster, "tasks": []string{arn}}, &d); err != nil {
			return res, err
		}
		if len(d.Tasks) == 1 && d.Tasks[0].LastStatus == "STOPPED" {
			t := d.Tasks[0]
			if len(t.Containers) == 0 || t.Containers[0].ExitCode == nil || *t.Containers[0].ExitCode != 0 {
				return res, fmt.Errorf("scan task stopped: %s %s", t.StopCode, t.StoppedReason)
			}
			break
		}
		if time.Now().After(deadline) {
			f.AWS.JSON(ctx, "ecs", f.Region, "AmazonEC2ContainerServiceV20141113.StopTask",
				map[string]any{"cluster": f.Cluster, "task": arn, "reason": "scan timeout"}, nil)
			return res, fmt.Errorf("scan task timed out")
		}
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case <-time.After(f.Poll):
		}
	}
	get, _ := http.NewRequestWithContext(ctx, "GET", f.url("GET", prefix+"result.json", 5*time.Minute), nil)
	resp, err = f.HTTP.Do(get)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, scanjob.MaxResultBytes+1))
	if resp.StatusCode != 200 || len(data) > scanjob.MaxResultBytes {
		return res, fmt.Errorf("result: %d, %d bytes", resp.StatusCode, len(data))
	}
	err = json.Unmarshal(data, &res)
	return res, err
}
