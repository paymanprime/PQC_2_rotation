package awsconn

import (
	"context"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/fakeaws"
	"github.com/paymanprime/rotation_pqc/internal/kex"
)

func TestInventory(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	srv.Trust("arn:aws:iam::111122223333:role/rotation-autopilot-read", "ext-acme-123")
	ours := &Client{Creds: Credentials{AccessKeyID: "AKIDOURS", SecretAccessKey: "x"}, HTTP: srv.Client(),
		Endpoint: func(string, string) string { return srv.URL }}
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	if _, err := Scan(context.Background(), ours, "arn:aws:iam::111122223333:role/rotation-autopilot-read", "wrong", "t-acme", []string{"eu-west-1"}, now, 7*24*time.Hour); err == nil {
		t.Fatal("wrong external id accepted")
	}
	inv, err := Scan(context.Background(), ours, "arn:aws:iam::111122223333:role/rotation-autopilot-read", "ext-acme-123", "t-acme", []string{"eu-west-1", "us-east-1"}, now, 7*24*time.Hour)
	if err != nil || len(inv.Problems) > 0 {
		t.Fatal(err, inv.Problems)
	}
	if len(inv.Listeners) != 2 || inv.Listeners[0].Status != kex.Change || inv.Listeners[0].Target != "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" || inv.Listeners[1].Status != kex.Compliant {
		t.Fatalf("listeners: %+v", inv.Listeners)
	}
	got := map[string]string{}
	for _, it := range inv.Certs {
		got[it.Finding.Subject] = it.Status + " " + it.Finding.KeyType + " " + it.Finding.Meta["in_use_by"]
	}
	want := map[string]string{"api.example.com": "affected ec256 main:443", "www.example.com": "compliant rsa2048 ", "k8s.example.com": "affected ec256 ", "n2.example.com": "compliant ec384 "}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if len(got) != 4 || len(inv.Skipped) != 1 {
		t.Fatalf("certificates: %v skipped %v", got, inv.Skipped)
	}
}
