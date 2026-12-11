package kex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/yamlite"
)

// ELBPolicyDefault is the policy a listener gets when it names none through
// the API, CloudFormation or Terraform (the console's default differs).
const ELBPolicyDefault = "ELBSecurityPolicy-2016-08"

// ELBRecommended is AWS's recommended post-quantum policy.
const ELBRecommended = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"

// pqTwin maps each current TLS 1.2/1.3 policy to the 2025-09 post-quantum
// policy with the same protocols and ciphers. Policies that still allow TLS
// 1.0 or 1.1, or older cipher sets, have no twin: moving them changes which
// clients can connect, which a person decides (assisted).
var pqTwin = map[string]string{
	"ELBSecurityPolicy-TLS13-1-2-2021-06":           "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06":       "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06":      "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06":      "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-2021-06":           "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04":      "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04":  "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04":      "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
}

// ELBPairs returns the policy pairs the template moves between, current to
// post-quantum; the lab measures each pair on the policy twin.
func ELBPairs() map[string]string {
	out := make(map[string]string, len(pqTwin))
	for k, v := range pqTwin {
		out[k] = v
	}
	return out
}

// ELBPolicyFinding judges one listener policy (from code or from the API).
func ELBPolicyFinding(client, file string, line int, subject, policy string) Finding {
	f := Finding{Surface: "tls", Client: client, File: file, Line: line, Subject: subject, Current: policy}
	if policy == "" {
		f.Current = ELBPolicyDefault + " (default)"
		policy = ELBPolicyDefault
	}
	switch {
	case strings.Contains(policy, "-PQ-"):
		f.Status, f.Reason = Compliant, "post-quantum policy"
	case pqTwin[policy] != "":
		f.Rule, f.Status, f.Target = "tls.elb.policy-no-pq", Change, pqTwin[policy]
		f.Reason = "the policy offers no hybrid key exchange; its post-quantum twin keeps the same protocols and ciphers"
	default:
		f.Rule, f.Status, f.Target = "tls.elb.policy-legacy", Assisted, ELBRecommended
		f.Reason = "the policy allows TLS 1.0 or 1.1 or older ciphers and has no post-quantum twin; the recommended policy drops them"
		f.Check = "review the load balancer's connection logs for TLS 1.0/1.1 and non-GCM cipher use before accepting; the lab twin lists which peers lose access"
	}
	f.Meta = map[string]string{}
	f.finish()
	return f
}

var (
	reTFListener = regexp.MustCompile(`(?m)^resource\s+"(aws_lb_listener|aws_alb_listener)"\s+"([^"]+)"\s*\{`)
	reTFAttr     = regexp.MustCompile(`(?m)^(\s*)(protocol|ssl_policy)\s*=\s*"([^"]*)"`)
)

// blockEnd returns the index just after the brace that closes the block
// opened at open, skipping strings and comments.
func blockEnd(s string, open int) int {
	depth, inStr := 0, false
	for i := open; i < len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '#' || (c == '/' && i+1 < len(s) && s[i+1] == '/'):
			for i < len(s) && s[i] != '\n' {
				i++
			}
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

// ELBTerraform reads aws_lb_listener resources with HTTPS or TLS.
func ELBTerraform(rel, src string) []Finding {
	var out []Finding
	for _, m := range reTFListener.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[4]:m[5]]
		open := strings.Index(src[m[0]:], "{") + m[0]
		end := blockEnd(src, open)
		body := src[open:end]
		proto, policy, line := "", "", strings.Count(src[:m[0]], "\n")+1
		for _, a := range reTFAttr.FindAllStringSubmatchIndex(body, -1) {
			key, val := body[a[4]:a[5]], body[a[6]:a[7]]
			if key == "protocol" {
				proto = val
			} else {
				policy = val
				line = strings.Count(src[:open+a[0]], "\n") + 1
			}
		}
		if proto != "HTTPS" && proto != "TLS" {
			continue
		}
		f := ELBPolicyFinding("elb-terraform", rel, line, src[m[2]:m[3]]+"."+name, policy)
		f.Meta["block_start"], f.Meta["block_end"] = strconv.Itoa(open), strconv.Itoa(end)
		out = append(out, f)
	}
	return out
}

// ELBTerraformEdit sets ssl_policy in the listener block, or adds it after
// the protocol line when the block relies on the default.
func ELBTerraformEdit(root string, f Finding) (Edit, error) {
	b, err := os.ReadFile(filepath.Join(root, f.File))
	if err != nil {
		return Edit{}, err
	}
	src := string(b)
	open, _ := strconv.Atoi(f.Meta["block_start"])
	end, _ := strconv.Atoi(f.Meta["block_end"])
	body := src[open:end]
	var nb string
	attrs := reTFAttr.FindAllStringSubmatchIndex(body, -1)
	replaced := false
	for _, a := range attrs {
		if body[a[4]:a[5]] == "ssl_policy" {
			nb = body[:a[6]] + f.Target + body[a[7]:]
			replaced = true
		}
	}
	if !replaced {
		for _, a := range attrs {
			if body[a[4]:a[5]] == "protocol" {
				eol := strings.Index(body[a[1]:], "\n") + a[1]
				nb = body[:eol+1] + body[a[2]:a[3]] + `ssl_policy = "` + f.Target + `"` + "\n" + body[eol+1:]
			}
		}
	}
	return Edit{Path: f.File, Before: src, After: src[:open] + nb + src[end:]}, nil
}

// ELBCloudFormation reads AWS::ElasticLoadBalancingV2::Listener resources.
func ELBCloudFormation(rel, src string) []Finding {
	var out []Finding
	if strings.HasPrefix(strings.TrimSpace(src), "{") {
		var doc struct {
			Resources map[string]struct {
				Type       string
				Properties struct{ Protocol, SslPolicy string }
			}
		}
		if json.Unmarshal([]byte(src), &doc) != nil {
			return nil
		}
		for name, r := range doc.Resources {
			if r.Type == "AWS::ElasticLoadBalancingV2::Listener" && (r.Properties.Protocol == "HTTPS" || r.Properties.Protocol == "TLS") {
				line := strings.Count(src[:strings.Index(src, `"`+name+`"`)], "\n") + 1
				out = append(out, ELBPolicyFinding("elb-cloudformation", rel, line, name, r.Properties.SslPolicy))
			}
		}
		return out
	}
	for _, doc := range yamlite.Parse(src) {
		res := doc.Get("Resources")
		if res == nil {
			continue
		}
		for _, r := range res.Children {
			if r.Str("Type") != "AWS::ElasticLoadBalancingV2::Listener" {
				continue
			}
			p := r.Get("Properties")
			if p == nil || (p.Str("Protocol") != "HTTPS" && p.Str("Protocol") != "TLS") {
				continue
			}
			line := r.Line
			if n := p.Get("SslPolicy"); n != nil {
				line = n.Line
			}
			out = append(out, ELBPolicyFinding("elb-cloudformation", rel, line, r.Key, p.Str("SslPolicy")))
		}
	}
	return out
}
