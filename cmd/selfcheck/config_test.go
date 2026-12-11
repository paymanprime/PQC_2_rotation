package main

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestConfigDefaults(t *testing.T) {
	c, err := LoadConfig(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || !c.Deadline.Equal(DefaultDeadline) || c.CacheTTL != 5*time.Minute || c.CheckTTL != 8*time.Second ||
		c.ClientPerMin != 10 || c.ClientBurst != 5 || c.HostPerMin != 2 || c.TargetPerMin != 60 || c.TargetBurst != 30 ||
		c.MaxInflight != 64 || c.TrustXFF || c.UseKnownIntermediates || len(c.OptOut) != 0 {
		t.Fatalf("defaults differ from the Stage 0 plan: %+v", c)
	}
}

func TestConfigOverrides(t *testing.T) {
	c, err := LoadConfig(env(map[string]string{
		"DEADLINE": "2027-03-01T00:00:00Z", "TRUST_XFF": "1", "CACHE_TTL": "0s", "CLIENT_PER_MIN": "1500",
		"OPT_OUT_DOMAINS": "Example.COM, shop.example.net.\nexample.org", "PROBE_EGRESS_IP": "203.0.113.9",
		"ABUSE_EMAIL": "abuse@example.com", "USE_KNOWN_INTERMEDIATES": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Deadline.Day() != 1 || !c.TrustXFF || c.CacheTTL != 0 || c.ClientPerMin != 1500 || !c.UseKnownIntermediates ||
		strings.Join(c.OptOut, " ") != "example.com shop.example.net example.org" || c.EgressIP.String() != "203.0.113.9" {
		t.Fatalf("overrides: %+v", c)
	}
}

func TestConfigRejectsBadValues(t *testing.T) {
	_, err := LoadConfig(env(map[string]string{
		"DEADLINE": "15 March", "TRUST_XFF": "yes", "CLIENT_PER_MIN": "0", "CHECK_TIMEOUT": "5m",
		"OPT_OUT_DOMAINS": "10.0.0.1", "PROBE_EGRESS_IP": "nat-gateway", "ABUSE_EMAIL": "Abuse <a@b.c>",
	}))
	if err == nil {
		t.Fatal("bad configuration accepted")
	}
	for _, name := range []string{"DEADLINE", "TRUST_XFF", "CLIENT_PER_MIN", "CHECK_TIMEOUT", "OPT_OUT_DOMAINS", "PROBE_EGRESS_IP", "ABUSE_EMAIL"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
}
