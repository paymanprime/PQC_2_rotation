package collect

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/deadline"
	"github.com/paymanprime/rotation_pqc/internal/yamlite"
)

func parseYAML(s string) []*yamlite.Node { return yamlite.Parse(s) }

// certManagerServers maps Issuer and ClusterIssuer names to their ACME server.
func certManagerServers(data string) map[string]string {
	out := map[string]string{}
	for _, d := range parseYAML(data) {
		k := d.Str("kind")
		if (k == "Issuer" || k == "ClusterIssuer") && d.Str("spec", "acme", "server") != "" {
			out[k+"/"+d.Str("metadata", "name")] = d.Str("spec", "acme", "server")
		}
	}
	return out
}

// CertManager reads Certificate resources. Defaults follow cert-manager:
// RSA 2048 when privateKey is absent; ECDSA 256 when the size is absent;
// renewal when one third of the duration remains unless renewBefore is set.
func CertManager(path, data string, issuers map[string]string) []Finding {
	var out []Finding
	for _, d := range parseYAML(data) {
		if d.Str("kind") != "Certificate" || !strings.HasPrefix(d.Str("apiVersion"), "cert-manager.io/") {
			continue
		}
		spec := d.Get("spec")
		if spec == nil {
			continue
		}
		name, ns := d.Str("metadata", "name"), d.Str("metadata", "namespace")
		f := Finding{Client: "cert-manager", File: path, Line: spec.Line, Subject: strings.Trim(ns+"/"+name, "/"),
			Meta: map[string]string{"name": name, "namespace": ns, "spec_line": strconv.Itoa(spec.Line), "spec_indent": strconv.Itoa(spec.Indent)}}
		pk := spec.Get("privateKey")
		alg, size := "RSA", ""
		if pk != nil {
			f.Meta["privatekey_line"], f.Meta["privatekey_indent"] = strconv.Itoa(pk.Line), strconv.Itoa(pk.Indent)
			if a := pk.Get("algorithm"); a != nil {
				alg, f.Line = a.Value, a.Line
				f.Meta["algorithm_line"] = strconv.Itoa(a.Line)
			}
			if s := pk.Get("size"); s != nil {
				size = s.Value
				f.Meta["size_line"] = strconv.Itoa(s.Line)
			}
			if r := pk.Get("rotationPolicy"); r != nil {
				f.Meta["rotation_line"] = strconv.Itoa(r.Line)
				if r.Value == "Never" {
					f.Notes = append(f.Notes, "rotationPolicy Never: a new key type is not generated until the policy is Always")
				}
			}
		}
		f.KeyFrom = "explicit"
		if pk == nil || pk.Get("algorithm") == nil {
			f.KeyFrom = "default: cert-manager uses RSA when no algorithm is set"
		}
		switch strings.ToUpper(alg) {
		case "ECDSA":
			f.KeyType = map[string]string{"": "ec256", "256": "ec256", "384": "ec384", "521": "ec521"}[size]
		case "RSA":
			f.KeyType = rsaKey(orDefault(size, "2048"))
		case "ED25519":
			f.KeyType = "ed25519"
		}
		if f.KeyType == "" {
			f.KeyType = "unknown"
		}
		ref := orDefault(spec.Str("issuerRef", "kind"), "Issuer") + "/" + spec.Str("issuerRef", "name")
		f.Meta["issuer"] = ref
		f.CA = issuers[ref]
		if f.CA == "" {
			f.CA = "unknown (issuer " + ref + " not found in this tree)"
		}
		f.Renewal = deadline.CertManager
		if rb := spec.Str("renewBefore"); rb != "" {
			if d, err := time.ParseDuration(rb); err == nil {
				f.Renewal = deadline.Policy{Kind: deadline.FixedBefore, Before: d, Check: time.Hour, Source: "renewBefore " + rb}
			}
		}
		out = append(out, f)
	}
	return out
}

var acmKeys = map[string]string{
	"RSA_2048": "rsa2048", "RSA_3072": "rsa3072", "RSA_4096": "rsa4096",
	"EC_prime256v1": "ec256", "EC_secp384r1": "ec384", "EC_secp521r1": "ec521",
}

// acmKey accepts both the request form (EC_prime256v1) and the describe
// form (EC-prime256v1).
func acmKey(v string) string {
	if k, ok := acmKeys[strings.Replace(v, "-", "_", 1)]; ok {
		return k
	}
	return "unknown"
}

var reTFBlock = regexp.MustCompile(`(?m)^resource\s+"(aws_acm_certificate|aws_lb_listener|aws_alb_listener|aws_lb_listener_certificate)"\s+"([^"]+)"\s*\{`)

// tfBlock returns the body of the block that opens at off, and its end.
func tfBlock(s string, open int) (string, int) {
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
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return s[open+1 : i], i
			}
		}
	}
	return s[open+1:], len(s)
}

var reTFAttr = regexp.MustCompile(`(?m)^\s*(key_algorithm|domain_name|certificate_arn|ssl_policy|private_key)\s*=\s*(.+?)\s*$`)

// Terraform reads ACM certificates and the listeners that use them.
func Terraform(path, data string) []Finding {
	var out []Finding
	listeners := map[string][]string{} // certificate reference -> listener addresses
	for _, m := range reTFBlock.FindAllStringSubmatchIndex(data, -1) {
		typ, name := data[m[2]:m[3]], data[m[4]:m[5]]
		body, _ := tfBlock(data, m[1]-1)
		attrs := map[string]string{}
		attrLine := map[string]int{}
		for _, a := range reTFAttr.FindAllStringSubmatchIndex(body, -1) {
			attrs[body[a[2]:a[3]]] = strings.Trim(body[a[4]:a[5]], `"`)
			attrLine[body[a[2]:a[3]]] = lineOf(data, m[1]+a[0])
		}
		addr := typ + "." + name
		if typ != "aws_acm_certificate" {
			if ref := attrs["certificate_arn"]; ref != "" {
				listeners[ref] = append(listeners[ref], addr)
			}
			continue
		}
		f := Finding{Client: "acm-terraform", File: path, Subject: addr, CA: "amazon", Renewal: deadline.ACM,
			Meta: map[string]string{"resource": addr, "block_line": strconv.Itoa(lineOf(data, m[0])), "domain_name": attrs["domain_name"]}}
		if _, imported := attrs["private_key"]; imported {
			f.CA, f.Renewal = "imported", deadline.None
			f.Notes = append(f.Notes, "imported certificate: ACM does not renew it")
		}
		if v, ok := attrs["key_algorithm"]; ok {
			f.KeyType, f.KeyFrom, f.Line = acmKey(v), "explicit", attrLine["key_algorithm"]
			f.Meta["key_line"] = strconv.Itoa(attrLine["key_algorithm"])
		} else {
			f.KeyType, f.KeyFrom, f.Line = "rsa2048", "default: ACM requests RSA_2048 when key_algorithm is absent", lineOf(data, m[0])
		}
		out = append(out, f)
	}
	for i := range out {
		addr := out[i].Meta["resource"]
		var uses []string
		for ref, ls := range listeners {
			if strings.Contains(ref, addr+".arn") || strings.Contains(ref, strings.Replace(addr, "aws_acm_certificate.", "aws_acm_certificate_validation.", 1)) {
				uses = append(uses, ls...)
			}
		}
		if len(uses) > 0 {
			out[i].Meta["used_by"] = strings.Join(uses, ",")
		}
	}
	return out
}

// CloudFormation reads AWS::CertificateManager::Certificate resources from
// JSON or YAML templates. KeyAlgorithm defaults to RSA_2048.
func CloudFormation(path, data string) ([]Finding, error) {
	var out []Finding
	add := func(logical, key string, line int, explicit bool) {
		f := Finding{Client: "acm-cloudformation", File: path, Line: line, Subject: logical, CA: "amazon", Renewal: deadline.ACM,
			Meta: map[string]string{"logical_id": logical}}
		if explicit {
			f.KeyType, f.KeyFrom = acmKey(key), "explicit"
		} else {
			f.KeyType, f.KeyFrom = "rsa2048", "default: KeyAlgorithm absent means RSA_2048"
		}
		out = append(out, f)
	}
	if strings.HasPrefix(strings.TrimSpace(data), "{") {
		var t struct {
			Resources map[string]struct {
				Type       string         `json:"Type"`
				Properties map[string]any `json:"Properties"`
			} `json:"Resources"`
		}
		if err := json.Unmarshal([]byte(data), &t); err != nil {
			return nil, fmt.Errorf("template is not valid JSON: %w", err)
		}
		for id, r := range t.Resources {
			if r.Type != "AWS::CertificateManager::Certificate" {
				continue
			}
			k, ok := r.Properties["KeyAlgorithm"].(string)
			line := lineOf(data, strings.Index(data, `"`+id+`"`))
			if ok {
				line = lineOf(data, strings.Index(data[strings.Index(data, `"`+id+`"`):], `"KeyAlgorithm"`)+strings.Index(data, `"`+id+`"`))
			}
			add(id, k, line, ok)
		}
		return out, nil
	}
	for _, d := range parseYAML(data) {
		res := d.Get("Resources")
		if res == nil {
			continue
		}
		for _, r := range res.Children {
			if r.Str("Type") != "AWS::CertificateManager::Certificate" {
				continue
			}
			if k := r.Get("Properties", "KeyAlgorithm"); k != nil {
				add(r.Key, k.Value, k.Line, true)
			} else {
				add(r.Key, "", r.Line, false)
			}
		}
	}
	return out, nil
}

// ACMDescribe reads the output of "aws acm describe-certificate", or a JSON
// array of such outputs, so the tool needs no AWS credentials of its own.
func ACMDescribe(path string, data []byte) ([]Finding, error) {
	type detail struct {
		CertificateArn     string   `json:"CertificateArn"`
		DomainName         string   `json:"DomainName"`
		KeyAlgorithm       string   `json:"KeyAlgorithm"`
		Type               string   `json:"Type"`
		NotBefore          any      `json:"NotBefore"`
		NotAfter           any      `json:"NotAfter"`
		InUseBy            []string `json:"InUseBy"`
		RenewalEligibility string   `json:"RenewalEligibility"`
	}
	type wrapper struct {
		Certificate detail `json:"Certificate"`
	}
	var many []wrapper
	if err := json.Unmarshal(data, &many); err != nil {
		var one wrapper
		if err2 := json.Unmarshal(data, &one); err2 != nil {
			return nil, fmt.Errorf("not describe-certificate output: %w", err)
		}
		many = []wrapper{one}
	}
	var out []Finding
	for i, w := range many {
		c := w.Certificate
		f := Finding{Client: "acm-api", File: path, Line: i + 1, Subject: c.DomainName, CA: "amazon",
			KeyType: acmKey(c.KeyAlgorithm), KeyFrom: "explicit", Renewal: deadline.ACM,
			Meta: map[string]string{"arn": c.CertificateArn, "type": c.Type, "in_use_by": strings.Join(c.InUseBy, ",")}}
		f.NotBefore, f.NotAfter = awsTime(c.NotBefore), awsTime(c.NotAfter)
		if c.Type == "IMPORTED" {
			f.CA, f.Renewal = "imported", deadline.None
		}
		if c.RenewalEligibility == "INELIGIBLE" && c.Type == "AMAZON_ISSUED" {
			f.Notes = append(f.Notes, "not eligible for managed renewal (not in use or validation failing): it will expire, not renew")
			f.Renewal = deadline.None
		}
		f.finish()
		out = append(out, f)
	}
	return out, nil
}

// awsTime accepts ISO 8601 (AWS CLI v2) or epoch seconds (some SDKs).
func awsTime(v any) time.Time {
	switch t := v.(type) {
	case string:
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.000000-07:00", "2006-01-02T15:04:05-07:00"} {
			if p, err := time.Parse(layout, t); err == nil {
				return p.UTC()
			}
		}
	case float64:
		return time.Unix(int64(t), 0).UTC()
	}
	return time.Time{}
}

// CertFile reads a PEM file that holds a leaf, optionally followed by its
// chain (fullchain.pem, fullchain.cer). It records what was actually issued.
func CertFile(path, data string) []Finding {
	var certs []*x509.Certificate
	rest := []byte(data)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 || certs[0].IsCA {
		return nil // a CA bundle, not a served certificate
	}
	leaf := certs[0]
	name := leaf.Subject.CommonName
	if len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	}
	f := Finding{Client: "certfile", File: path, Line: 1, Subject: name, KeyFrom: "issued certificate",
		CA: leaf.Issuer.CommonName, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Renewal: deadline.None,
		Meta: map[string]string{"chain_length": strconv.Itoa(len(certs))}}
	f.KeyType = LeafKey(leaf)
	f.Renewal.Source = "renewal rule comes from the client that manages this file"
	return []Finding{f}
}

// LeafKey normalises a certificate's subject key type.
func LeafKey(c *x509.Certificate) string {
	switch c.PublicKeyAlgorithm {
	case x509.ECDSA:
		return map[int]string{256: "ec256", 384: "ec384", 521: "ec521"}[ecdsaBits(c)]
	case x509.RSA:
		return rsaKey(strconv.Itoa(rsaBits(c)))
	case x509.Ed25519:
		return "ed25519"
	}
	return "unknown"
}
