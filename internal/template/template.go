// Package template writes the change for one queue item: the edited files,
// the exact rollback (the files as they were), and the commands that make
// the change take effect.
package template

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/queue"
)

// Version is recorded in every evidence bundle.
const Version = "templates/1.0.0"

type FileEdit struct {
	Path   string `json:"path"`
	Before string `json:"-"`
	After  string `json:"-"`
}

type Change struct {
	FindingID string     `json:"finding_id"`
	Client    string     `json:"client"`
	Subject   string     `json:"subject"`
	From      string     `json:"from_key_type"`
	Target    string     `json:"target_key_type"`
	Files     []FileEdit `json:"files"`
	Commands  []string   `json:"commands"` // run after the change is merged and deployed
	Notes     []string   `json:"notes,omitempty"`
	Template  string     `json:"template"`
}

// Make builds the change for an item, reading files under root.
func Make(root string, it queue.Item) (Change, error) {
	f := it.Finding
	c := Change{FindingID: f.ID, Client: f.Client, Subject: f.Subject, From: f.KeyType, Target: it.Target, Template: Version}
	if it.Target == "" {
		return c, fmt.Errorf("no target key type")
	}
	if f.Client == "acm-api" {
		c.Commands = acmAPICommands(f.Subject, f.Meta["arn"], f.Meta["in_use_by"])
		c.Notes = append(c.Notes, "certificate managed outside code: the change is a sequence of AWS commands")
		return c, nil
	}
	b, err := os.ReadFile(filepath.Join(root, f.File))
	if err != nil {
		return c, err
	}
	before := string(b)
	var after string
	switch f.Client {
	case "certbot":
		after, err = certbotEdit(before, it), nil
		flags := "--key-type ecdsa --elliptic-curve secp384r1"
		if strings.HasPrefix(it.Target, "rsa") {
			flags = "--key-type rsa --rsa-key-size " + strings.TrimPrefix(it.Target, "rsa")
		}
		if f.Meta["reuse_key"] == "true" {
			flags += " --new-key"
		}
		c.Commands = []string{
			"certbot renew --cert-name " + f.Meta["cert_name"] + " " + flags + " --dry-run",
			"certbot renew --cert-name " + f.Meta["cert_name"] + " " + flags + " --force-renewal",
		}
		c.Notes = append(c.Notes, "certbot writes the renewal file itself when the commands run; the edited file is the expected result and is what V1 checks")
	case "acme.sh":
		after = acmeShEdit(before, it)
		kl := "ec-" + strings.TrimPrefix(it.Target, "ec")
		if strings.HasPrefix(it.Target, "rsa") {
			kl = strings.TrimPrefix(it.Target, "rsa")
			c.Notes = append(c.Notes, "moving from ECC to RSA changes acme.sh's directory (no _ecc suffix): re-run --install-cert afterwards")
		}
		c.Commands = []string{"acme.sh --issue -d " + f.Meta["domain"] + " --keylength " + kl + " --force"}
	case "lego":
		after, err = legoEdit(before, it)
		c.Commands = []string{"run the edited command once with the \"run\" subcommand instead of \"renew\" to obtain the new certificate now"}
	case "cert-manager":
		after, err = certManagerEdit(before, it)
		c.Commands = []string{"kubectl apply -f " + f.File, "cmctl renew " + f.Meta["name"] + " -n " + orDefault(f.Meta["namespace"], "default")}
	case "caddy":
		after = caddyEdit(before, it)
		c.Commands = []string{"caddy reload --config " + f.File, "remove the stored certificate for the affected names from Caddy's storage, then reload, so the new key type is issued now"}
	case "traefik":
		after, err = traefikEdit(before, it)
		c.Commands = []string{"restart Traefik", "to issue now rather than at the next renewal, stop Traefik and remove this resolver's entries from its acme.json storage (keep a copy), then start it"}
	case "acm-terraform":
		after, err = terraformEdit(before, it)
		c.Commands = []string{"terraform plan  (attach the output to the pull request: the verifier cannot see your state)", "terraform apply", "after the probe confirms the new chain, a follow-up change removes the old certificate"}
	case "acm-cloudformation":
		after, err = cloudFormationEdit(before, it)
		c.Commands = []string{"deploy the stack: CloudFormation replaces the certificate (a new one first) and updates references"}
	default:
		return c, fmt.Errorf("no template for %s", f.Client)
	}
	if err != nil {
		return c, err
	}
	c.Files = []FileEdit{{Path: f.File, Before: before, After: after}}
	return c, nil
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func certbotEdit(src string, it queue.Item) string {
	t := parse(src)
	sec := atoi(it.Finding.Meta["renewalparams_line"])
	end := len(t.lines)
	for i := sec; i < len(t.lines); i++ {
		if strings.HasPrefix(strings.TrimSpace(t.lines[i]), "[") {
			end = i
			break
		}
	}
	set := func(k, v string) {
		for i := sec; i < end; i++ {
			if kk, _, ok := strings.Cut(t.lines[i], "="); ok && strings.TrimSpace(kk) == k {
				t.set(i+1, k+" = "+v)
				return
			}
		}
		t.insertAfter(sec, k+" = "+v)
		end++
	}
	if strings.HasPrefix(it.Target, "ec") {
		set("elliptic_curve", map[string]string{"ec256": "secp256r1", "ec384": "secp384r1", "ec521": "secp521r1"}[it.Target])
		set("key_type", "ecdsa")
	} else {
		set("rsa_key_size", strings.TrimPrefix(it.Target, "rsa"))
		set("key_type", "rsa")
	}
	return t.String()
}

func acmeShEdit(src string, it queue.Item) string {
	t := parse(src)
	v := "'ec-" + strings.TrimPrefix(it.Target, "ec") + "'"
	if strings.HasPrefix(it.Target, "rsa") {
		v = "'" + strings.TrimPrefix(it.Target, "rsa") + "'"
	}
	if n := atoi(it.Finding.Meta["keylength_line"]); n > 0 {
		t.set(n, "Le_Keylength="+v)
	} else {
		t.insertAfter(atoi(it.Finding.Meta["domain_line"]), "Le_Keylength="+v)
	}
	return t.String()
}

var reLegoKey = regexp.MustCompile(`(--key-type|-k)(=|\s+)("?)([A-Za-z0-9]+)("?)`)

func legoEdit(src string, it queue.Item) (string, error) {
	t := parse(src)
	start, end := it.Finding.Line, atoi(it.Finding.Meta["end_line"])
	for n := start; n <= end; n++ {
		if m := reLegoKey.FindStringSubmatch(t.lines[n-1]); m != nil {
			v := it.Target
			if m[4] == strings.ToUpper(m[4]) {
				v = strings.ToUpper(v) // lego v5 documents upper-case values (EC256); keep the file's style
			}
			t.set(n, reLegoKey.ReplaceAllString(t.lines[n-1], "${1}${2}${3}"+v+"${5}"))
			return t.String(), nil
		}
	}
	line := t.lines[start-1]
	i := strings.Index(line, "lego")
	if i < 0 {
		return "", fmt.Errorf("lego invocation not found on line %d", start)
	}
	t.set(start, line[:i+4]+" --key-type "+it.Target+line[i+4:])
	return t.String(), nil
}

func certManagerEdit(src string, it queue.Item) (string, error) {
	t := parse(src)
	m := it.Finding.Meta
	alg, size := "ECDSA", strings.TrimPrefix(it.Target, "ec")
	if strings.HasPrefix(it.Target, "rsa") {
		alg, size = "RSA", strings.TrimPrefix(it.Target, "rsa")
	}
	if pk := atoi(m["privatekey_line"]); pk > 0 {
		child := strings.Repeat(" ", atoi(m["privatekey_indent"])+2)
		if n := atoi(m["algorithm_line"]); n > 0 {
			child = indentOf(t.lines[n-1])
		}
		// Replace in place where present; insert the rest after privateKey,
		// bottom-up so earlier line numbers stay valid.
		var insert []string
		for _, kv := range [][2]string{{"algorithm", alg}, {"size", size}, {"rotationPolicy", "Always"}} {
			if n := atoi(m[strings.ToLower(kv[0][:1])+kv[0][1:]+"_line"]); n > 0 && kv[0] != "rotationPolicy" {
				t.set(n, child+kv[0]+": "+kv[1])
			} else if n := atoi(m["rotation_line"]); kv[0] == "rotationPolicy" && n > 0 {
				t.set(n, child+"rotationPolicy: Always")
			} else {
				insert = append(insert, child+kv[0]+": "+kv[1])
			}
		}
		t.insertAfter(pk, insert...)
		return t.String(), nil
	}
	spec := atoi(m["spec_line"])
	if spec == 0 {
		return "", fmt.Errorf("spec not found")
	}
	ind := strings.Repeat(" ", atoi(m["spec_indent"])+2)
	if spec < len(t.lines) {
		if next := indentOf(t.lines[spec]); len(next) > atoi(m["spec_indent"]) {
			ind = next
		}
	}
	t.insertAfter(spec, ind+"privateKey:", ind+"  algorithm: "+alg, ind+"  size: "+size, ind+"  rotationPolicy: Always")
	return t.String(), nil
}

func caddyEdit(src string, it queue.Item) string {
	t := parse(src)
	v := map[string]string{"ec384": "p384", "ec256": "p256", "rsa2048": "rsa2048", "rsa4096": "rsa4096"}[it.Target]
	f := it.Finding
	if f.KeyFrom == "explicit" {
		line := t.lines[f.Line-1]
		t.set(f.Line, indentOf(line)+"key_type "+v)
		return t.String()
	}
	if open := atoi(f.Meta["global_open_line"]); open > 0 {
		ind := "\t"
		if open < len(t.lines) && strings.TrimSpace(t.lines[open]) != "}" {
			ind = indentOf(t.lines[open])
		}
		t.insertAfter(open, ind+"key_type "+v)
		return t.String()
	}
	t.insertAfter(0, "{", "\tkey_type "+v, "}", "")
	return t.String()
}

var reTraefikKeyFlag = regexp.MustCompile(`(?i)(acme\.keytype[= ]"?)([A-Za-z0-9]+)`)

func traefikEdit(src string, it queue.Item) (string, error) {
	t := parse(src)
	f := it.Finding
	v := map[string]string{"ec384": "EC384", "ec256": "EC256", "rsa2048": "RSA2048", "rsa4096": "RSA4096", "rsa8192": "RSA8192"}[it.Target]
	if n := atoi(f.Meta["keytype_line"]); n > 0 {
		line := t.lines[n-1]
		if reTraefikKeyFlag.MatchString(line) {
			t.set(n, reTraefikKeyFlag.ReplaceAllString(line, "${1}"+v))
		} else {
			t.set(n, replaceValue(line, v))
		}
		return t.String(), nil
	}
	acme := atoi(f.Meta["acme_line"])
	switch {
	case acme > 0 && strings.HasSuffix(strings.ToLower(f.File), ".toml"):
		t.insertAfter(acme, indentOf(t.lines[acme-1])+`  keyType = "`+v+`"`)
	case acme > 0:
		ind := strings.Repeat(" ", atoi(f.Meta["acme_indent"])+2)
		if acme < len(t.lines) && len(indentOf(t.lines[acme])) > atoi(f.Meta["acme_indent"]) {
			ind = indentOf(t.lines[acme])
		}
		t.insertAfter(acme, ind+"keyType: "+v)
	default:
		// Flag-based configuration without a keytype flag: add one beside the
		// resolver's first flag.
		line := t.lines[f.Line-1]
		i := strings.Index(strings.ToLower(line), "--certificatesresolvers.")
		if i < 0 {
			return "", fmt.Errorf("resolver flag not found on line %d", f.Line)
		}
		t.insertAfter(f.Line, line[:i]+"--certificatesresolvers."+f.Meta["resolver"]+".acme.keytype="+v)
	}
	return t.String(), nil
}

var reTFHeader = regexp.MustCompile(`(?m)^resource\s+"([^"]+)"\s+"([^"]+)"\s*\{`)

type tfBlock struct {
	typ, name  string
	start, end int // byte offsets of the whole block
}

func tfBlocks(s string) []tfBlock {
	var out []tfBlock
	for _, m := range reTFHeader.FindAllStringSubmatchIndex(s, -1) {
		depth, inStr, end := 0, false, len(s)
	scan:
		for i := m[1] - 1; i < len(s); i++ {
			switch c := s[i]; {
			case inStr:
				if c == '\\' {
					i++
				} else if c == '"' {
					inStr = false
				}
			case c == '"':
				inStr = true
			case c == '{':
				depth++
			case c == '}':
				depth--
				if depth == 0 {
					end = i + 1
					break scan
				}
			}
		}
		out = append(out, tfBlock{s[m[2]:m[3]], s[m[4]:m[5]], m[0], end})
	}
	return out
}

// terraformEdit adds a replacement certificate with the target key, copies
// the validation resources that belong to the old one, and points the
// listeners at the new certificate. The old certificate stays in the file,
// so the rollback only has to point the listeners back.
func terraformEdit(src string, it queue.Item) (string, error) {
	addr := it.Finding.Meta["resource"]
	name := strings.TrimPrefix(addr, "aws_acm_certificate.")
	suffix := "_" + strings.ReplaceAll(it.Target, "ec", "p")
	alg := map[string]string{"ec384": "EC_secp384r1", "rsa2048": "RSA_2048"}[it.Target]
	if alg == "" {
		return "", fmt.Errorf("ACM cannot issue %s", it.Target)
	}
	blocks := tfBlocks(src)
	for _, b := range blocks {
		if b.typ == "aws_acm_certificate" && b.name == name+suffix {
			return src, nil // the replacement already exists: nothing to do
		}
	}
	renames := map[string]string{addr + ".": "aws_acm_certificate." + name + suffix + "."}
	var copies []string
	var cert *tfBlock
	for i := range blocks {
		if blocks[i].typ == "aws_acm_certificate" && blocks[i].name == name {
			cert = &blocks[i]
		}
	}
	if cert == nil {
		return "", fmt.Errorf("%s not found", addr)
	}
	body := src[cert.start:cert.end]
	body = strings.Replace(body, `"`+name+`"`, `"`+name+suffix+`"`, 1)
	if regexp.MustCompile(`(?m)^\s*key_algorithm\s*=`).MatchString(body) {
		body = regexp.MustCompile(`(?m)^(\s*key_algorithm\s*=\s*)"[^"]*"`).ReplaceAllString(body, `${1}"`+alg+`"`)
	} else {
		body = regexp.MustCompile(`(?m)^(\s*)(domain_name\s*=.*)$`).ReplaceAllString(body, "${1}${2}\n${1}key_algorithm     = \""+alg+"\"")
	}
	copies = append(copies, body)
	// Validation records and the validation resource follow the certificate.
	for _, b := range blocks {
		text := src[b.start:b.end]
		if (b.typ == "aws_route53_record" || b.typ == "aws_acm_certificate_validation") && strings.Contains(text, addr+".") {
			renames[b.typ+"."+b.name+"."] = b.typ + "." + b.name + suffix + "."
			renames[b.typ+"."+b.name+" "] = b.typ + "." + b.name + suffix + " "
		}
	}
	for _, b := range blocks {
		text := src[b.start:b.end]
		if (b.typ == "aws_route53_record" || b.typ == "aws_acm_certificate_validation") && strings.Contains(text, addr+".") {
			c := strings.Replace(text, `"`+b.name+`"`, `"`+b.name+suffix+`"`, 1)
			for from, to := range renames {
				c = strings.ReplaceAll(c, from, to)
			}
			copies = append(copies, c)
		}
	}
	// Point listeners at the new certificate (through its validation if any).
	out := src
	for _, b := range blocks {
		if b.typ != "aws_lb_listener" && b.typ != "aws_alb_listener" && b.typ != "aws_lb_listener_certificate" {
			continue
		}
		text := src[b.start:b.end]
		n := text
		for from, to := range renames {
			n = strings.ReplaceAll(n, from, to)
		}
		out = strings.Replace(out, text, n, 1)
	}
	header := fmt.Sprintf("\n# Added by autopilot change %s: replacement for %s with key %s.\n# The old certificate stays until the probe confirms the new chain; a later change removes it.\n", it.Finding.ID, addr, alg)
	out = strings.TrimRight(out, "\n") + "\n" + header + strings.Join(copies, "\n\n") + "\n"
	return out, nil
}

var reCFNKeyJSON = regexp.MustCompile(`("KeyAlgorithm"\s*:\s*)"[^"]*"`)

func cloudFormationEdit(src string, it queue.Item) (string, error) {
	alg := map[string]string{"ec384": "EC_secp384r1", "rsa2048": "RSA_2048"}[it.Target]
	if strings.HasPrefix(strings.TrimSpace(src), "{") {
		if reCFNKeyJSON.MatchString(src) {
			return reCFNKeyJSON.ReplaceAllString(src, `${1}"`+alg+`"`), nil
		}
		logical := it.Finding.Meta["logical_id"]
		i := strings.Index(src, `"`+logical+`"`)
		j := strings.Index(src[i:], `"Properties"`)
		k := strings.Index(src[i+j:], "{")
		if i < 0 || j < 0 || k < 0 {
			return "", fmt.Errorf("Properties of %s not found", logical)
		}
		at := i + j + k + 1
		return src[:at] + ` "KeyAlgorithm": "` + alg + `",` + src[at:], nil
	}
	t := parse(src)
	if it.Finding.KeyFrom == "explicit" {
		t.set(it.Finding.Line, replaceValue(t.lines[it.Finding.Line-1], alg))
		return t.String(), nil
	}
	return "", fmt.Errorf("adding KeyAlgorithm to a YAML template is not automated yet")
}

func acmAPICommands(domain, arn, inUse string) []string {
	return []string{
		"aws acm request-certificate --domain-name " + domain + " --key-algorithm EC_secp384r1 --validation-method DNS",
		"create the DNS validation record shown by: aws acm describe-certificate --certificate-arn NEW_ARN",
		"for each listener in " + orDefault(inUse, "(none recorded)") + ": aws elbv2 modify-listener --listener-arn LISTENER --certificates CertificateArn=NEW_ARN",
		"after the probe confirms the new chain: aws acm delete-certificate --certificate-arn " + arn,
	}
}
