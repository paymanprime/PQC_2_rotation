package main

import (
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	web := map[string]string{"DATABASE_URL": "postgres://app@db/autopilot", "BASE_URL": "https://app.example.com", "SESSION_KEY": strings.Repeat("k", 32),
		"WEBHOOK_SECRETS": "new,old", "GITHUB_CLIENT_ID": "Iv1.x", "GITHUB_CLIENT_SECRET": "s", "SCANNER_ROLE_ARN": "arn:aws:iam::1:role/s"}
	if c, err := Load("web", func(k string) string { return web[k] }); err != nil || len(c.WebhookSecrets) != 2 {
		t.Fatal(err)
	}
	web["SESSION_KEY"] = "short"
	if _, err := Load("web", func(k string) string { return web[k] }); err == nil {
		t.Fatal("short session key accepted")
	}
	// The web mode does not need, and is not given, any AWS setting; the
	// worker refuses to start without the sandbox network.
	worker := map[string]string{"DATABASE_URL": "x", "GITHUB_APP_ID": "1", "GITHUB_APP_KMS_KEY": "arn:k", "AWS_REGION": "us-east-1",
		"SCAN_CLUSTER": "scan", "SCAN_TASK_DEFINITION": "autopilot-scan:3", "SCAN_BUCKET": "b"}
	if _, err := Load("worker", func(k string) string { return worker[k] }); err == nil || !strings.Contains(err.Error(), "SCAN_SUBNETS") {
		t.Fatal(err)
	}
	worker["SCAN_SUBNETS"], worker["SCAN_SECURITY_GROUPS"] = "subnet-a, subnet-b", "sg-1"
	if c, err := Load("worker", func(k string) string { return worker[k] }); err != nil || len(c.Subnets) != 2 {
		t.Fatal(err)
	}
	if _, err := Load("both", func(string) string { return "" }); err == nil {
		t.Fatal("unknown mode")
	}
}
