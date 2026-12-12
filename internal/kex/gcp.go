package kex

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Google Cloud load balancers (S5.5). An SSL policy's
// post_quantum_key_exchange is DEFAULT, ENABLED or DEFERRED. DEFAULT (and a
// proxy with no policy) has offered X25519MLKEM768 since October 2026;
// DEFERRED withholds it until October 2027, after which Google turns it on
// regardless. A DEFERRED policy is therefore both a gap now and a change
// that will happen to the customer later whether or not they test for it.
// ENABLED in Terraform needs the google provider 7.34.0 or later.

var (
	reGCPPolicy = regexp.MustCompile(`(?m)^resource\s+"(google_compute_ssl_policy|google_compute_region_ssl_policy)"\s+"([^"]+)"\s*\{`)
	reGCPAttr   = regexp.MustCompile(`(?m)^(\s*)(post_quantum_key_exchange|min_tls_version|profile)\s*=\s*"([^"]*)"`)
	reGProvider = regexp.MustCompile(`(?s)google\s*=\s*\{[^}]*?version\s*=\s*"([^"]+)"`)
)

// GCPProviderOK reports whether a version constraint for hashicorp/google
// admits only releases at or above 7.34.0 (">= 7.34", "~> 7.34", "~> 8.0").
func GCPProviderOK(constraint string) bool {
	c := strings.TrimSpace(constraint)
	for _, op := range []string{">=", "~>", "="} {
		if v, ok := strings.CutPrefix(c, op); ok {
			parts := strings.Split(strings.TrimSpace(v), ".")
			maj, err1 := strconv.Atoi(parts[0])
			min := 0
			var err2 error
			if len(parts) > 1 {
				min, err2 = strconv.Atoi(parts[1])
			}
			return err1 == nil && err2 == nil && (maj > 7 || maj == 7 && min >= 34)
		}
	}
	return false
}

// GCPSSLPolicy reads SSL policies from Terraform. providers is the google
// provider constraint found in the repository, if any.
func GCPSSLPolicy(rel, src, providers string) []Finding {
	var out []Finding
	for _, m := range reGCPPolicy.FindAllStringSubmatchIndex(src, -1) {
		open := strings.Index(src[m[0]:], "{") + m[0]
		end := blockEnd(src, open)
		body := src[open:end]
		vals, lines := map[string]string{}, map[string]int{}
		for _, a := range reGCPAttr.FindAllStringSubmatchIndex(body, -1) {
			k := body[a[4]:a[5]]
			vals[k] = body[a[6]:a[7]]
			lines[k] = strings.Count(src[:open+a[0]], "\n") + 1
		}
		subject := src[m[2]:m[3]] + "." + src[m[4]:m[5]]
		line := strings.Count(src[:m[0]], "\n") + 1
		meta := map[string]string{"block_start": strconv.Itoa(open), "block_end": strconv.Itoa(end)}
		if vals["post_quantum_key_exchange"] == "DEFERRED" {
			f := Finding{Surface: "tls", Client: "gcp-terraform", File: rel, Line: lines["post_quantum_key_exchange"], Subject: subject,
				Rule: "gcp.sslpolicy.pq-deferred", Current: "DEFERRED", Target: "ENABLED", Status: Change, Meta: meta,
				Reason: "the policy withholds X25519MLKEM768 until October 2027, when Google enables it anyway; enabling it now lets the change be tested"}
			if !GCPProviderOK(providers) {
				f.Status = Assisted
				f.Check = `grep -A3 'hashicorp/google' .terraform.lock.hcl   # ENABLED needs provider 7.34.0 or later`
			}
			f.finish()
			out = append(out, f)
		}
		if v := vals["min_tls_version"]; v == "TLS_1_0" || v == "TLS_1_1" || v == "" {
			cur := v
			if cur == "" {
				cur = "TLS_1_0 (default)"
			}
			f := Finding{Surface: "tls", Client: "gcp-terraform", File: rel, Line: line, Subject: subject, Rule: "gcp.sslpolicy.legacy-tls",
				Current: cur, Target: "TLS_1_2", Status: Assisted, Meta: meta,
				Reason: "TLS 1.0 and 1.1 clients cannot use hybrid key exchange, which needs TLS 1.3; raising the minimum turns them away, so a person decides",
				Check:  "load-balancer logs: count handshakes below TLS 1.2 over the last 30 days"}
			f.finish()
			out = append(out, f)
		}
	}
	return out
}

// GCPProviderConstraint finds the google provider's version constraint in
// a Terraform file, if it declares one.
func GCPProviderConstraint(src string) string {
	if m := reGProvider.FindStringSubmatch(src); m != nil {
		return m[1]
	}
	return ""
}

// GCPSSLPolicyEdit sets post_quantum_key_exchange to ENABLED.
func GCPSSLPolicyEdit(root string, f Finding) (Edit, error) {
	b, err := os.ReadFile(filepath.Join(root, f.File))
	if err != nil {
		return Edit{}, err
	}
	src := string(b)
	open, _ := strconv.Atoi(f.Meta["block_start"])
	end, _ := strconv.Atoi(f.Meta["block_end"])
	body := src[open:end]
	for _, a := range reGCPAttr.FindAllStringSubmatchIndex(body, -1) {
		if body[a[4]:a[5]] == "post_quantum_key_exchange" {
			nb := body[:a[6]] + f.Target + body[a[7]:]
			return Edit{Path: f.File, Before: src, After: src[:open] + nb + src[end:]}, nil
		}
	}
	return Edit{}, os.ErrNotExist
}
