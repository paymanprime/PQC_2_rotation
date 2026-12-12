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
	c, err := Load("worker", func(k string) string { return worker[k] })
	if err != nil || len(c.Subnets) != 2 || !c.Probe || c.APIVersion != "" {
		t.Fatal(c, err)
	}
	worker["PROBE_AFTER_MERGE"], worker["GITHUB_API_VERSION"] = "0", "2022-11-28"
	if c, err := Load("worker", func(k string) string { return worker[k] }); err != nil || c.Probe || c.APIVersion != "2022-11-28" {
		t.Fatal(c, err)
	}
	worker["GITHUB_API_VERSION"] = "latest"
	if _, err := Load("worker", func(k string) string { return worker[k] }); err == nil {
		t.Fatal("a version that is not a date was accepted")
	}
	// Stage 4: evidence keys come in pairs; a model needs its key; -once
	// takes one kind of work.
	worker["GITHUB_API_VERSION"], worker["EVIDENCE_P384_KEY"] = "", "arn:p384"
	if _, err := Load("worker", func(k string) string { return worker[k] }); err == nil || !strings.Contains(err.Error(), "go together") {
		t.Fatalf("one evidence key: %v", err)
	}
	worker["EVIDENCE_MLDSA_KEY"], worker["MODEL_PROVIDER_A"] = "arn:mldsa", "anthropic:m"
	if _, err := Load("worker", func(k string) string { return worker[k] }); err == nil || !strings.Contains(err.Error(), "no key") {
		t.Fatalf("model without key: %v", err)
	}
	worker["MODEL_PROVIDER_A_KEY"] = "k"
	if c, err := Load("worker", func(k string) string { return worker[k] }); err != nil || c.ModelA != "anthropic:m" || c.EvidenceMLDSAKey != "arn:mldsa" {
		t.Fatal(c, err)
	}
	if once, err := onceArg("worker", []string{"-once", "evidence-sign"}); err != nil || once != "evidence-sign" {
		t.Fatal(once, err)
	}
	for _, a := range [][]string{{"-once"}, {"-once", "scan.repo"}, {"extra"}} {
		if _, err := onceArg("worker", a); err == nil {
			t.Fatalf("%v accepted", a)
		}
	}
	if _, err := onceArg("web", []string{"-once", "evidence-sign"}); err == nil {
		t.Fatal("-once accepted by the web mode")
	}
	if _, err := Load("both", func(string) string { return "" }); err == nil {
		t.Fatal("unknown mode")
	}
	rc := map[string]string{"DATABASE_URL": "x", "AWS_REGION": "us-east-1", "RUNNER_CA_KMS_KEY": "alias/runner-ca"}
	if _, err := Load("runner-control", func(k string) string { return rc[k] }); err == nil || !strings.Contains(err.Error(), "RUNNER_DOMAIN") {
		t.Fatalf("runner control without its domain: %v", err)
	}
	rc["RUNNER_DOMAIN"] = "runner.example.com"
	if c, err := Load("runner-control", func(k string) string { return rc[k] }); err != nil || c.RunnerListen != ":8443" {
		t.Fatal(c, err)
	}
}

// TestLoadStage5: data keys, the region and the peers are optional but
// checked when given.
func TestLoadStage5(t *testing.T) {
	web := map[string]string{"DATABASE_URL": "postgres://app@db/autopilot", "BASE_URL": "https://app.example.com", "SESSION_KEY": strings.Repeat("k", 32),
		"WEBHOOK_SECRETS": "s", "GITHUB_CLIENT_ID": "Iv1.x", "GITHUB_CLIENT_SECRET": "s", "SCANNER_ROLE_ARN": "arn:aws:iam::1:role/s"}
	get := func(k string) string { return web[k] }
	c, err := Load("web", get)
	if err != nil || c.Region5 != "us" {
		t.Fatal(c.Region5, err)
	}
	for k, v := range map[string]string{"AUTOPILOT_REGION": "ap", "DATA_KEYS": "k1:short", "PEER_HOSTS": "us=http://app.example.com"} {
		web[k] = v
		if _, err := Load("web", get); err == nil {
			t.Fatalf("%s=%s accepted", k, v)
		}
		delete(web, k)
	}
	web["DATA_KEYS"] = "k1:" + strings.Repeat("A", 43) + "="
	web["PEER_HOSTS"] = "eu=https://eu.app.example.com"
	if _, err := Load("web", get); err == nil || !strings.Contains(err.Error(), "does not name this region") {
		t.Fatalf("peers without this region: %v", err)
	}
	web["PEER_HOSTS"] = "us=https://app.example.com, eu=https://eu.app.example.com"
	if _, err := Load("web", get); err == nil || !strings.Contains(err.Error(), "DIRECTORY_KEY") {
		t.Fatalf("two regions without a directory key: %v", err)
	}
	web["DIRECTORY_KEY"] = strings.Repeat("d", 32)
	if c, err = Load("web", get); err != nil {
		t.Fatal(err)
	}
	hosts, _ := peerHosts(c.PeerHosts)
	if len(hosts) != 2 || hosts["eu"] != "https://eu.app.example.com" {
		t.Fatal(hosts)
	}
	// Stage 6: a dedicated cell is a deployment of its own, named ded-NAME,
	// and the shared regions can route to it.
	web["AUTOPILOT_REGION"] = "ded-bigco"
	web["PEER_HOSTS"] = "us=https://app.example.com,eu=https://eu.app.example.com,ded-bigco=https://bigco.app.example.com"
	if c, err = Load("web", get); err != nil || c.Region5 != "ded-bigco" {
		t.Fatal(c.Region5, err)
	}
	for _, bad := range []string{"ded-", "ded-Big", "ded-" + strings.Repeat("x", 25), "dedicated"} {
		web["AUTOPILOT_REGION"] = bad
		if _, err := Load("web", get); err == nil {
			t.Fatalf("AUTOPILOT_REGION=%s accepted", bad)
		}
	}
}
