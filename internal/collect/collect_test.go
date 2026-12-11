package collect

import (
	"os"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/deadline"
)

const gts = "https://dv.acme-v02.api.pki.goog/directory"

func TestScanRepo(t *testing.T) {
	res, err := Scan("testdata/repo")
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		client, file, subject, key, ca string
		line                           int
		renewBefore90                  time.Duration // r for a 90-day certificate
	}
	wants := []want{
		{"acme.sh", "acme.sh/shop.example.com_ecc/shop.example.com.conf", "shop.example.com", "ec256", ZeroSSL, 8, 30 * deadline.Day},
		{"caddy", "caddy/Caddyfile", "global options", "ec256", gts, 1, 30 * deadline.Day},
		{"caddy", "caddy/Caddyfile", "legacy.example.com", "rsa2048", gts, 13, 30 * deadline.Day},
		{"acm-cloudformation", "cloudformation/edge.yaml", "EdgeCertificate", "ec256", "amazon", 9, 45 * deadline.Day},
		{"acm-cloudformation", "cloudformation/legacy.json", "LegacyCert", "rsa2048", "amazon", 4, 45 * deadline.Day},
		{"cert-manager", "k8s/edge-cert.yaml", "web/edge", "ec256", gts, 11, 30 * deadline.Day},
		{"cert-manager", "k8s/edge-cert.yaml", "web/internal", "rsa2048", gts, 23, 15 * deadline.Day},
		{"certbot", "letsencrypt/renewal/api.example.com.conf", "api.example.com", "ec256", gts, 15, 30 * deadline.Day},
		{"certbot", "letsencrypt/renewal/old.example.com.conf", "old.example.com", "rsa2048", LetsEncrypt, 7, 20 * deadline.Day},
		{"lego", "scripts/renew-lego.sh", "reports.example.com,metrics.example.com", "ec256", gts, 4, 21 * deadline.Day},
		{"acm-terraform", "terraform/main.tf", "aws_acm_certificate.api", "ec256", "amazon", 3, 45 * deadline.Day},
		{"acm-terraform", "terraform/main.tf", "aws_acm_certificate.www", "rsa2048", "amazon", 15, 45 * deadline.Day},
		{"traefik", "traefik/docker-compose.yml", "resolver edge", "ec256", gts, 7, 30 * deadline.Day},
		{"traefik", "traefik/traefik.yml", "resolver gts", "ec256", gts, 10, 30 * deadline.Day},
		{"traefik", "traefik/traefik.yml", "resolver le", "rsa4096", LetsEncrypt, 13, 30 * deadline.Day},
	}
	got := map[string]Finding{}
	for _, f := range res.Findings {
		got[f.Client+"|"+f.File+"|"+f.Subject] = f
	}
	if len(res.Findings) != len(wants) {
		for _, f := range res.Findings {
			t.Logf("found %s %s %q", f.Client, f.File, f.Subject)
		}
		t.Fatalf("%d findings, want %d (skipped: %v)", len(res.Findings), len(wants), res.Skipped)
	}
	for _, w := range wants {
		f, ok := got[w.client+"|"+w.file+"|"+w.subject]
		if !ok {
			t.Errorf("missing %s %s %q", w.client, w.file, w.subject)
			continue
		}
		if f.KeyType != w.key || f.CA != w.ca || f.Line != w.line {
			t.Errorf("%s %q: key %s ca %s line %d; want %s %s %d (%s)", w.client, w.subject, f.KeyType, f.CA, f.Line, w.key, w.ca, w.line, f.KeyFrom)
		}
		if r := f.Renewal.RenewBefore(90 * deadline.Day); r != w.renewBefore90 {
			t.Errorf("%s %q: renew before %s, want %s (%s)", w.client, w.subject, deadline.Days(r), deadline.Days(w.renewBefore90), f.RenewalRule)
		}
		if len(f.ID) != 8 {
			t.Errorf("%s %q: id %q", w.client, w.subject, f.ID)
		}
	}
	// Warnings that change what a template must do.
	if f := got["certbot|letsencrypt/renewal/old.example.com.conf|old.example.com"]; f.Meta["reuse_key"] != "true" {
		t.Error("certbot reuse_key not detected")
	}
	if f := got["cert-manager|k8s/edge-cert.yaml|web/edge"]; len(f.Notes) == 0 {
		t.Error("cert-manager rotationPolicy Never not flagged")
	}
	if f := got["acm-terraform|terraform/main.tf|aws_acm_certificate.api"]; f.Meta["used_by"] != "aws_lb_listener.https" {
		t.Errorf("listener link: %q", f.Meta["used_by"])
	}
}

func TestACMDescribe(t *testing.T) {
	b, err := os.ReadFile("testdata/acm-describe.json")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ACMDescribe("acm-describe.json", b)
	if err != nil || len(fs) != 2 {
		t.Fatalf("%v %d", err, len(fs))
	}
	if fs[0].KeyType != "ec256" || fs[0].NotAfter.Format("2006-01-02") != "2027-06-06" || fs[0].Renewal.Source != deadline.ACM.Source {
		t.Errorf("first: %+v", fs[0])
	}
	if fs[1].KeyType != "rsa2048" || fs[1].CA != "imported" || fs[1].Renewal.Kind != deadline.Manual || fs[1].NotAfter.IsZero() {
		t.Errorf("second: %+v", fs[1])
	}
}
