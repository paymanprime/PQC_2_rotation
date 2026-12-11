package queue

import (
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/deadline"
)

func TestBuild(t *testing.T) {
	res, err := collect.Scan("../collect/testdata/repo")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	items := Build(catalogue.Seed(), res.Findings, Options{Now: now, Margin: 7 * deadline.Day})
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Status]++
	}
	// GTS ECDSA (certbot api, lego, Caddy global, Traefik gts and edge,
	// cert-manager edge): renewal will fail. ACM P-256 in Terraform and
	// CloudFormation: affected. ZeroSSL and GTS RSA: unknown.
	want := map[string]int{"renewal-will-fail": 6, "affected": 2, "unknown": 3, "compliant": 4}
	for k, v := range want {
		if counts[k] != v {
			for _, it := range items {
				t.Logf("%-18s %-20s %-40s %s", it.Status, it.Finding.Client, it.Finding.Subject, it.Finding.KeyType)
			}
			t.Fatalf("%s: %d, want %d", k, counts[k], v)
		}
	}
	// The queue is ordered: failing renewals first, then by due date.
	for i := 1; i < len(items); i++ {
		if items[i-1].Status == items[i].Status && items[i].Due.Before(items[i-1].Due) {
			t.Fatalf("not sorted at %d", i)
		}
	}
	for _, it := range items {
		switch {
		case it.Status == "renewal-will-fail" && it.Target != "rsa3072" && it.Target != "rsa4096":
			t.Errorf("%s %s: target %s; GTS ECDSA is affected, so the target must be RSA", it.Finding.Client, it.Finding.Subject, it.Target)
		case it.Finding.CA == "amazon" && it.Status == "affected" && it.Target != "ec384":
			t.Errorf("ACM target %s", it.Target)
		case it.Finding.Client == "caddy" && it.Status == "renewal-will-fail" && it.Target != "rsa4096":
			t.Errorf("Caddy has no RSA 3072: target %s", it.Target)
		}
	}
}

func TestACMDates(t *testing.T) {
	// An ACM P-256 certificate expiring 6 June 2027 renews 22 April, after
	// 15 March: it must be replaced by hand before the deadline.
	f := collect.Finding{Client: "acm-api", CA: "amazon", KeyType: "ec256", Subject: "app.example.com",
		NotBefore: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 6, 6, 23, 59, 59, 0, time.UTC),
		Renewal: deadline.ACM}
	it := Build(catalogue.Seed(), []collect.Finding{f}, Options{Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), Margin: 7 * deadline.Day})[0]
	if it.Status != "affected" || it.Assessment.Action != deadline.ForceReplace || it.Due.Format("2006-01-02") != "2027-03-08" {
		t.Fatalf("%+v %+v", it, it.Assessment)
	}
}

func TestACMRenewalDoesNotFix(t *testing.T) {
	// Expiring 20 April, ACM renews it on 6 March, before the deadline, but
	// with the same P-256 key algorithm: the queue still asks for a
	// replacement by 8 March, not a configuration change by 6 March.
	f := collect.Finding{Client: "acm-api", CA: "amazon", KeyType: "ec256", Subject: "early.example.com",
		NotBefore: time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 4, 20, 0, 0, 0, 0, time.UTC),
		Renewal: deadline.ACM}
	it := Build(catalogue.Seed(), []collect.Finding{f}, Options{Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), Margin: 7 * deadline.Day})[0]
	if it.Assessment.Action != deadline.ForceReplace || it.Due.Format("2006-01-02") != "2027-03-08" || it.Assessment.Note == "" {
		t.Fatalf("%+v", it.Assessment)
	}
}
