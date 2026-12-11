package redact

import (
	"strings"
	"testing"
)

func TestRedacts(t *testing.T) {
	for in, gone := range map[string]string{
		"aws_access_key_id = AKIAIOSFODNN7EXAMPLE":                                   "AKIAIOSFODNN7EXAMPLE",
		"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY":           "wJalrXUtnFEMI",
		"token: ghs_16C7e42F292c6912E7710c838347Ae178B4a12ab":                        "ghs_16C7",
		"GITHUB=github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789": "github_pat_",
		"password=\"hunter2 hunter2\"":                                               "hunter2",
		"client_secret: s3cr3t":                                                      "s3cr3t",
		"auth eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxMjMifQ.c2lnbmF0dXJlc2ln":              "eyJhbGci",
		"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----":     "MHcCAQEE",
		"slack xoxb-1234567890-abcdefghij":                                           "xoxb-",
	} {
		out, n := String(in)
		if n == 0 || strings.Contains(out, gone) || !strings.Contains(out, "REDACTED") {
			t.Errorf("%q -> %q (%d)", in, out, n)
		}
	}
}

func TestLeavesConfigurationAlone(t *testing.T) {
	for _, in := range []string{
		"[renewalparams]\nkey_type = ecdsa\nelliptic_curve = secp384r1\nrsa_key_size = 3072\n",
		"ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;\nssl_certificate_key /etc/ssl/key.pem;\n",
		"privateKey:\n  algorithm: ECDSA\n  size: 384\n  rotationPolicy: Always\n",
		"KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n",
		"key_algorithm = \"EC_secp384r1\"\nssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n",
	} {
		if out, n := String(in); n != 0 || out != in {
			t.Errorf("changed configuration:\n%s\n->\n%s", in, out)
		}
	}
}
