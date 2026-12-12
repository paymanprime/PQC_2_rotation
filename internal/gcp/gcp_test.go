package gcp_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/civerify"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

const versions = `terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "%s"
    }
  }
}
`

const lb = `resource "google_compute_ssl_policy" "edge" {
  name                      = "edge"
  profile                   = "MODERN"
  min_tls_version           = "TLS_1_2"
  post_quantum_key_exchange = "%s"
}

resource "google_compute_target_https_proxy" "edge" {
  name       = "edge"
  url_map    = google_compute_url_map.edge.id
  ssl_policy = google_compute_ssl_policy.edge.id
}

resource "google_kms_crypto_key" "release" {
  name     = "release-signing"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "%s"
  }
}

resource "google_privateca_certificate_authority" "root" {
  pool                     = google_privateca_ca_pool.pool.name
  certificate_authority_id = "root"
  location                 = "us-central1"
  key_spec {
    algorithm = "EC_P384_SHA384"
  }
}
`

func repo(t *testing.T, provider, pq, kms string) string {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "infra"), 0o755)
	os.WriteFile(filepath.Join(d, "infra/versions.tf"), []byte(strings.Replace(versions, "%s", provider, 1)), 0o644)
	src := strings.Replace(strings.Replace(lb, "%s", pq, 1), "%s", kms, 1)
	os.WriteFile(filepath.Join(d, "infra/lb.tf"), []byte(src), 0o644)
	return d
}

var in = scanjob.Input{Now: time.Date(2027, 8, 2, 0, 0, 0, 0, time.UTC), Margin: 7 * 24 * time.Hour}

func TestGoogleCloud(t *testing.T) {
	for _, c := range []struct {
		provider, pq, kms string
		wantStatus        string
		wantChange        bool
	}{
		{"~> 7.40", "DEFERRED", "EC_SIGN_P256_SHA256", "change", true},
		{"~> 6.0", "DEFERRED", "EC_SIGN_P256_SHA256", "assisted", false},
		{"~> 7.40", "ENABLED", "PQ_SIGN_ML_DSA_65", "", false},
	} {
		res, err := scanjob.ScanDir(repo(t, c.provider, c.pq, c.kms), in)
		if err != nil {
			t.Fatal(err)
		}
		status, changes := "", 0
		var rules []string
		for _, f := range res.Findings {
			rules = append(rules, f.Rule+"="+f.Status)
			if f.Rule == "gcp.sslpolicy.pq-deferred" {
				status = f.Status
			}
		}
		for _, ch := range res.Changes {
			if strings.HasPrefix(ch.Template, "kex/gcp-terraform") {
				changes++
				for _, r := range ch.Results {
					if !r.Pass {
						t.Fatalf("%s: %s", r.Property, r.Detail)
					}
				}
				if !strings.Contains(ch.Files[0].Diff, `+  post_quantum_key_exchange = "ENABLED"`) {
					t.Fatal(ch.Files[0].Diff)
				}
			}
		}
		t.Logf("provider %-8s policy %-9s kms %-20s -> %v; verified changes %d", c.provider, c.pq, c.kms, rules, changes)
		if status != c.wantStatus || (changes == 1) != c.wantChange {
			t.Errorf("%+v: status %q changes %d", c, status, changes)
		}
	}
}

// A pull request that defers post-quantum key exchange fails the CI check.
func TestDeferralFailsCI(t *testing.T) {
	r, err := civerify.Judge(repo(t, "~> 7.40", "ENABLED", "PQ_SIGN_ML_DSA_65"), repo(t, "~> 7.40", "DEFERRED", "PQ_SIGN_ML_DSA_65"), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("verdict %s: %s %s", r.Verdict, r.Items[0].Outcome, r.Items[0].Detail)
	if r.Verdict != civerify.Fail {
		t.Fatal(r.Verdict)
	}
}
