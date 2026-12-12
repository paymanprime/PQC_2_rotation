// Package gcp inventories Google Cloud cryptography declared in Terraform
// (S5.5), beside the load-balancer policies in package kex: Cloud KMS
// signing keys, Certificate Authority Service CAs and Certificate Manager
// issuance configurations. Cloud KMS offers ML-DSA-44 and -65 for signing
// in general availability; CA Service and Certificate Manager offer only
// RSA and ECDSA, so their findings say what the strongest available choice
// is and that the post-quantum step waits on Google.
package gcp

import (
	"regexp"
	"strings"
)

type Finding struct {
	Rule, File, Subject, Current, Target, Status, Reason string
	Line                                                 int
}

var (
	reRes  = regexp.MustCompile(`(?m)^resource\s+"(google_kms_crypto_key|google_privateca_certificate_authority|google_certificate_manager_certificate_issuance_config)"\s+"([^"]+)"\s*\{`)
	reAlgo = regexp.MustCompile(`(?m)^\s*(algorithm|key_algorithm|purpose)\s*=\s*"([^"]*)"`)
)

func blockEnd(s string, open int) int {
	depth, inStr := 0, false
	for i := open; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' && (i == 0 || s[i-1] != '\\'):
			inStr = !inStr
		case inStr:
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// PQSigning lists the Cloud KMS post-quantum signing algorithms. The first
// four reached general availability on 29 July 2026.
var PQSigning = map[string]bool{"PQ_SIGN_ML_DSA_44": true, "PQ_SIGN_ML_DSA_65": true, "PQ_SIGN_ML_DSA_44_EXTERNAL_MU": true,
	"PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256": true, "PQ_SIGN_ML_DSA_65_EXTERNAL_MU": true, "PQ_SIGN_ML_DSA_87": true,
	"PQ_SIGN_ML_DSA_87_EXTERNAL_MU": true, "PQ_SIGN_SLH_DSA_SHA2_128S": true}

// Terraform reads one file.
func Terraform(rel, src string) []Finding {
	var out []Finding
	for _, m := range reRes.FindAllStringSubmatchIndex(src, -1) {
		typ, name := src[m[2]:m[3]], src[m[4]:m[5]]
		open := strings.Index(src[m[0]:], "{") + m[0]
		body := src[open:blockEnd(src, open)]
		vals := map[string]string{}
		line := strings.Count(src[:m[0]], "\n") + 1
		for _, a := range reAlgo.FindAllStringSubmatchIndex(body, -1) {
			vals[body[a[2]:a[3]]] = body[a[4]:a[5]]
			if body[a[2]:a[3]] != "purpose" {
				line = strings.Count(src[:open+a[0]], "\n") + 1
			}
		}
		subj := typ + "." + name
		switch typ {
		case "google_kms_crypto_key":
			if vals["purpose"] != "ASYMMETRIC_SIGN" {
				continue
			}
			alg := vals["algorithm"]
			if PQSigning[alg] {
				continue
			}
			out = append(out, Finding{Rule: "gcp.kms.sign-classical", File: rel, Line: line, Subject: subj, Current: alg, Target: "PQ_SIGN_ML_DSA_65",
				Status: "assisted", Reason: "Cloud KMS signs with ML-DSA in general availability; a post-quantum key is a new key, and every verifier must accept ML-DSA before signing moves"})
		case "google_privateca_certificate_authority":
			out = append(out, Finding{Rule: "gcp.cas.classical-only", File: rel, Line: line, Subject: subj, Current: vals["algorithm"], Target: "EC_P384_SHA384",
				Status: "blocked", Reason: "CA Service offers RSA and ECDSA keys only; P-384 is the strongest it offers, and a post-quantum CA waits on Google or moves to another CA"})
		case "google_certificate_manager_certificate_issuance_config":
			out = append(out, Finding{Rule: "gcp.certmanager.key-algorithm", File: rel, Line: line, Subject: subj, Current: vals["key_algorithm"], Target: "ECDSA_P256",
				Status: "blocked", Reason: "Certificate Manager issuance configurations offer RSA_2048 or ECDSA_P256 only"})
		}
	}
	return out
}
