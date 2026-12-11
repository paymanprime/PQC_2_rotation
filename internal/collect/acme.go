package collect

import (
	"bufio"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/deadline"
)

// Certbot reads one renewal configuration file (/etc/letsencrypt/renewal/NAME.conf).
func Certbot(path, data string) ([]Finding, error) {
	f := Finding{Client: "certbot", File: path, Meta: map[string]string{}}
	name := strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".conf")
	f.Subject, f.Meta["cert_name"] = name, name
	section, version := "", ""
	vals := map[string]string{}
	lines := map[string]int{}
	sc := bufio.NewScanner(strings.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			if section == "renewalparams" {
				f.Meta["renewalparams_line"] = strconv.Itoa(n)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		key := section + "." + k
		vals[key], lines[key] = v, n
		if section == "" && k == "version" {
			version = v
		}
	}
	if _, ok := f.Meta["renewalparams_line"]; !ok {
		return nil, fmt.Errorf("no [renewalparams] section")
	}
	// Certbot treats a missing key_type as RSA: before 1.25.0 the default was
	// not written to the file.
	kt, ktOK := vals["renewalparams.key_type"]
	switch {
	case !ktOK:
		f.KeyFrom = "default: key_type absent, which certbot reads as rsa"
		f.KeyType = rsaKey(orDefault(vals["renewalparams.rsa_key_size"], "2048"))
		f.Line, _ = strconv.Atoi(f.Meta["renewalparams_line"])
	case kt == "ecdsa":
		f.KeyFrom, f.Line = "explicit", lines["renewalparams.key_type"]
		f.KeyType = map[string]string{"secp256r1": "ec256", "secp384r1": "ec384", "secp521r1": "ec521"}[orDefault(vals["renewalparams.elliptic_curve"], "secp256r1")]
	case kt == "rsa":
		f.KeyFrom, f.Line = "explicit", lines["renewalparams.key_type"]
		f.KeyType = rsaKey(orDefault(vals["renewalparams.rsa_key_size"], "2048"))
	default:
		f.KeyType, f.KeyFrom = "unknown", "explicit: "+kt
	}
	if f.KeyType == "" {
		f.KeyType = "unknown"
	}
	f.CA = orDefault(vals["renewalparams.server"], LetsEncrypt)
	f.PreferredChain = vals["renewalparams.preferred_chain"]
	if vals["renewalparams.reuse_key"] == "True" {
		f.Notes = append(f.Notes, "reuse_key is set: changing the key type needs --new-key")
		f.Meta["reuse_key"] = "true"
	}
	if rb, ok := vals[".renew_before_expiry"]; ok {
		if d, err := parseHumanDays(rb); err == nil {
			f.Renewal = deadline.Policy{Kind: deadline.FixedBefore, Before: d, Check: 12 * time.Hour,
				Source: fmt.Sprintf("renew_before_expiry = %s (line %d)", rb, lines[".renew_before_expiry"])}
		}
	}
	if f.Renewal.Source == "" {
		f.Renewal = deadline.CertbotFixed
		if major, _, _ := strings.Cut(version, "."); atoi(major) >= 4 {
			f.Renewal = deadline.CertbotV4
		}
		f.Notes = append(f.Notes, "renewal rule from the version that last wrote this file ("+orDefault(version, "unknown")+"); confirm the installed certbot")
	}
	return []Finding{f}, nil
}

// AcmeSh reads an acme.sh per-domain configuration (~/.acme.sh/DOMAIN[_ecc]/DOMAIN.conf).
func AcmeSh(path, data string) ([]Finding, error) {
	f := Finding{Client: "acme.sh", File: path, Meta: map[string]string{}}
	vals, lines := map[string]string{}, map[string]int{}
	sc := bufio.NewScanner(strings.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		vals[k], lines[k] = strings.Trim(v, `'"`), n
	}
	f.Subject = vals["Le_Domain"]
	if f.Subject == "" {
		return nil, fmt.Errorf("no Le_Domain")
	}
	f.Meta["domain"] = f.Subject
	switch kl, ok := vals["Le_Keylength"]; {
	case !ok || kl == "":
		f.KeyType, f.KeyFrom, f.Line = "ec256", "default: acme.sh issues ec-256 unless told otherwise", lines["Le_Domain"]
	case strings.HasPrefix(kl, "ec-"):
		f.KeyType, f.KeyFrom, f.Line = "ec"+strings.TrimPrefix(kl, "ec-"), "explicit", lines["Le_Keylength"]
	default:
		f.KeyType, f.KeyFrom, f.Line = rsaKey(kl), "explicit", lines["Le_Keylength"]
	}
	f.Meta["keylength_line"] = strconv.Itoa(lines["Le_Keylength"])
	f.Meta["domain_line"] = strconv.Itoa(lines["Le_Domain"])
	f.CA = orDefault(vals["Le_API"], ZeroSSL)
	f.PreferredChain = vals["Le_Preferred_Chain"]
	f.Renewal = deadline.AcmeSh
	if d := atoi(vals["Le_RenewalDays"]); d > 0 {
		f.Renewal = deadline.Policy{Kind: deadline.AfterIssue, After: time.Duration(d) * deadline.Day, Check: deadline.Day,
			Source: fmt.Sprintf("Le_RenewalDays=%d (line %d)", d, lines["Le_RenewalDays"])}
	}
	return []Finding{f}, nil
}

var shellWords = regexp.MustCompile(`"[^"]*"|'[^']*'|\S+`)

// Lego finds lego invocations in scripts, unit files and compose files.
// Continuation lines are joined; flags may come before or after the
// subcommand.
func Lego(path, data string) []Finding {
	var out []Finding
	lines := strings.Split(data, "\n")
	for i := 0; i < len(lines); i++ {
		start := i
		cmd := lines[i]
		for strings.HasSuffix(strings.TrimRight(cmd, " "), "\\") && i+1 < len(lines) {
			i++
			cmd = strings.TrimSuffix(strings.TrimRight(cmd, " "), "\\") + " " + lines[i]
		}
		words := shellWords.FindAllString(cmd, -1)
		at := -1
		for j, w := range words {
			if b := w[strings.LastIndex(w, "/")+1:]; b == "lego" || b == "lego\"" {
				at = j
				break
			}
		}
		if at < 0 || strings.HasPrefix(strings.TrimSpace(cmd), "#") {
			continue
		}
		f := Finding{Client: "lego", File: path, Line: start + 1, Meta: map[string]string{}}
		var domains []string
		args := words[at+1:]
		flag := func(j int) (string, string, int) {
			w := strings.Trim(args[j], `"'`)
			if k, v, ok := strings.Cut(w, "="); ok {
				return k, v, j
			}
			if j+1 < len(args) {
				return w, strings.Trim(args[j+1], `"'`), j + 1
			}
			return w, "", j
		}
		for j := 0; j < len(args); j++ {
			if !strings.HasPrefix(args[j], "-") {
				continue
			}
			k, v, next := flag(j)
			switch k {
			case "--key-type", "-k":
				f.KeyType, f.KeyFrom = map[string]string{"ec256": "ec256", "ec384": "ec384", "rsa2048": "rsa2048", "rsa3072": "rsa3072", "rsa4096": "rsa4096", "rsa8192": "rsa8192"}[strings.ToLower(v)], "explicit"
				f.Meta["key_type_flag"] = k
				j = next
			case "--domains", "-d":
				domains = append(domains, v)
				j = next
			case "--server", "-s":
				f.CA, j = v, next
			case "--days", "--renew-days":
				if d := atoi(v); d > 0 {
					f.Renewal = deadline.Policy{Kind: deadline.FixedBefore, Before: time.Duration(d) * deadline.Day, Check: deadline.Day,
						Source: fmt.Sprintf("lego %s %d (line %d)", k, d, start+1)}
				}
				j = next
			case "--preferred-chain":
				f.PreferredChain, j = v, next
			}
		}
		if f.KeyType == "" && f.KeyFrom == "explicit" {
			f.KeyType = "unknown"
		}
		if f.KeyFrom == "" {
			f.KeyType, f.KeyFrom = "ec256", "default: lego --key-type ec256"
		}
		f.CA = orDefault(f.CA, LetsEncrypt)
		if f.Renewal.Source == "" {
			f.Renewal = deadline.Lego
		}
		f.Subject = strings.Join(domains, ",")
		if f.Subject == "" {
			f.Subject = fmt.Sprintf("lego at line %d", start+1)
		}
		f.Meta["end_line"] = strconv.Itoa(i + 1)
		out = append(out, f)
	}
	return out
}

// Caddyfile reads key_type, acme_ca and renewal_window_ratio from the
// global options block, and key_type inside tls blocks of site blocks.
func Caddyfile(path, data string) []Finding {
	lines := strings.Split(data, "\n")
	depth, globalOpen, sawContent := 0, false, false
	global := Finding{Client: "caddy", File: path, Subject: "global options", Meta: map[string]string{}}
	var sites []Finding
	site := ""
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if depth == 0 && !sawContent && line == "{" {
			globalOpen = true
			global.Meta["global_open_line"] = strconv.Itoa(i + 1)
		}
		if depth == 0 && line != "{" && strings.HasSuffix(line, "{") {
			site = strings.TrimSpace(strings.TrimSuffix(line, "{"))
		}
		sawContent = true
		inGlobal := globalOpen && depth == 1
		switch {
		case fields[0] == "key_type" && len(fields) > 1:
			kt := map[string]string{"p256": "ec256", "p384": "ec384", "rsa2048": "rsa2048", "rsa4096": "rsa4096", "ed25519": "ed25519"}[fields[1]]
			if kt == "" {
				kt = "unknown"
			}
			if inGlobal {
				global.KeyType, global.KeyFrom, global.Line = kt, "explicit", i+1
			} else {
				sites = append(sites, Finding{Client: "caddy", File: path, Line: i + 1, Subject: site, KeyType: kt, KeyFrom: "explicit", Meta: map[string]string{"scope": "tls block"}})
			}
		case fields[0] == "acme_ca" && len(fields) > 1 && inGlobal:
			global.CA = fields[1]
		case fields[0] == "renewal_window_ratio" && len(fields) > 1 && inGlobal:
			if r, err := strconv.ParseFloat(fields[1], 64); err == nil && r > 0 && r < 1 {
				global.Renewal = deadline.Policy{Kind: deadline.FractionLeft, Fraction: r, Check: 10 * time.Minute,
					Source: fmt.Sprintf("renewal_window_ratio %s (line %d)", fields[1], i+1)}
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if globalOpen && depth == 0 && global.Meta["global_close_line"] == "" {
			global.Meta["global_close_line"] = strconv.Itoa(i + 1)
		}
	}
	if global.KeyFrom == "" {
		global.KeyType, global.KeyFrom = "ec256", "default: Caddy key_type p256"
		global.Line = atoi(global.Meta["global_open_line"])
	}
	if global.CA == "" {
		global.CA = LetsEncrypt
		global.Notes = append(global.Notes, "no acme_ca: Caddy uses Let's Encrypt and falls back to ZeroSSL")
	}
	if global.Renewal.Source == "" {
		global.Renewal = deadline.Caddy
	}
	global.Notes = append(global.Notes, "Caddy keeps an existing key in storage; the template removes the stored certificate so the new key type takes effect (confirm in the lab)")
	out := []Finding{global}
	for _, s := range sites {
		s.CA, s.Renewal = global.CA, global.Renewal
		out = append(out, s)
	}
	return out
}

var reTraefikFlag = regexp.MustCompile(`(?i)--certificatesresolvers\.([a-z0-9_-]+)\.acme\.(keytype|caserver|certificatesduration|preferredchain)[= ]"?([^\s"]+)`)

// Traefik reads certificate resolvers from static configuration in YAML or
// TOML, and from command-line flags in compose files and manifests.
func Traefik(path, data string) []Finding {
	byName := map[string]*Finding{}
	get := func(name string, line int) *Finding {
		if f, ok := byName[name]; ok {
			return f
		}
		f := &Finding{Client: "traefik", File: path, Line: line, Subject: "resolver " + name, Meta: map[string]string{"resolver": name}}
		byName[name] = f
		return f
	}
	set := func(f *Finding, key, val string, line int) {
		switch strings.ToLower(key) {
		case "keytype":
			f.KeyType = map[string]string{"EC256": "ec256", "EC384": "ec384", "RSA2048": "rsa2048", "RSA4096": "rsa4096", "RSA8192": "rsa8192"}[strings.ToUpper(val)]
			if f.KeyType == "" {
				f.KeyType = "unknown"
			}
			f.KeyFrom, f.Line = "explicit", line
			f.Meta["keytype_line"] = strconv.Itoa(line)
		case "caserver":
			f.CA = val
		case "certificatesduration":
			if h := atoi(val); h > 0 {
				f.Meta["duration_hours"] = val
			}
		case "preferredchain":
			f.PreferredChain = val
		}
	}
	for _, m := range reTraefikFlag.FindAllStringSubmatchIndex(data, -1) {
		name, key, val := data[m[2]:m[3]], data[m[4]:m[5]], data[m[6]:m[7]]
		line := lineOf(data, m[0])
		set(get(name, line), key, val, line)
	}
	ext := strings.ToLower(path[strings.LastIndex(path, ".")+1:])
	switch ext {
	case "yml", "yaml":
		for _, doc := range parseYAML(data) {
			res := doc.Get("certificatesResolvers")
			if res == nil {
				continue
			}
			for _, r := range res.Children {
				acme := r.Get("acme")
				if acme == nil {
					continue
				}
				f := get(r.Key, acme.Line)
				f.Meta["acme_line"] = strconv.Itoa(acme.Line)
				f.Meta["acme_indent"] = strconv.Itoa(acme.Indent)
				for _, c := range acme.Children {
					set(f, c.Key, c.Value, c.Line)
				}
			}
		}
	case "toml":
		cur := ""
		for i, raw := range strings.Split(data, "\n") {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "[") {
				h := strings.Trim(line, "[] ")
				parts := strings.Split(h, ".")
				cur = ""
				if len(parts) == 3 && strings.EqualFold(parts[0], "certificatesResolvers") && parts[2] == "acme" {
					cur = parts[1]
					f := get(cur, i+1)
					f.Meta["acme_line"] = strconv.Itoa(i + 1)
				}
				continue
			}
			if cur == "" {
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				set(get(cur, i+1), strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`), i+1)
			}
		}
	}
	var out []Finding
	for _, f := range byName {
		if f.KeyFrom == "" {
			f.KeyType, f.KeyFrom = "rsa4096", "default: Traefik keyType RSA4096"
		}
		f.CA = orDefault(f.CA, LetsEncrypt)
		f.Renewal = deadline.Traefik
		if h := atoi(f.Meta["duration_hours"]); h > 0 {
			if p, ok := deadline.TraefikFor(time.Duration(h) * time.Hour); ok {
				f.Renewal = p
			} else {
				f.Notes = append(f.Notes, "certificatesDuration under 30 days: renewal rule not modelled")
			}
		}
		out = append(out, *f)
	}
	return out
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// parseHumanDays reads certbot's "30 days", "2 weeks", "720 hours".
func parseHumanDays(s string) (time.Duration, error) {
	f := strings.Fields(strings.ToLower(s))
	if len(f) == 0 {
		return 0, fmt.Errorf("empty")
	}
	n, err := strconv.Atoi(f[0])
	if err != nil {
		return 0, err
	}
	unit := "days"
	if len(f) > 1 {
		unit = f[1]
	}
	switch strings.TrimSuffix(unit, "s") {
	case "day":
		return time.Duration(n) * deadline.Day, nil
	case "week":
		return time.Duration(n) * 7 * deadline.Day, nil
	case "hour":
		return time.Duration(n) * time.Hour, nil
	}
	return 0, fmt.Errorf("unit %q", unit)
}
