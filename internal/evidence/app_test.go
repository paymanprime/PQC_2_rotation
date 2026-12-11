package evidence

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRecordSeal(t *testing.T) {
	r := Record{Schema: AppSchema, Repository: "acme/infra", Template: "kex/nginx@1", LabRun: "run-1", PullRequest: 3,
		Finding: AppFinding{FID: "f1", Surface: "tls", Rule: "nginx.ssl_ecdh_curve.no-hybrid", Current: "X25519", Status: "change"},
		Checks:  []Check{{Property: "V1 applies cleanly", Pass: true, Detail: "ok"}}, ProbeHost: "api.example.com"}
	r.Seal()
	if !r.Valid() {
		t.Fatal("fresh record invalid")
	}
	r.Probes = append(r.Probes, Probe{CheckedAt: time.Unix(0, 0).UTC(), PQ: "yes", Closes: true})
	if r.Valid() {
		t.Fatal("a probe added without resealing went unnoticed")
	}
	r.Close("pass", time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC))
	b, _ := json.Marshal(r)
	var back Record
	json.Unmarshal(b, &back)
	if !back.Valid() || back.Outcome != "pass" {
		t.Fatalf("round trip: %s", b)
	}
	back.LabRun = "run-2"
	if back.Valid() {
		t.Fatal("an edited lab run went unnoticed")
	}
}
