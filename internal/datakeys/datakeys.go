// Package datakeys finds asymmetric data-encryption keys and the
// ciphertexts made with them (S6.2), and judges each against
// harvest-now-decrypt-later: anything encrypted today to a classical
// public key can be read by whoever stores it until a quantum computer
// exists. Signatures can be replaced on the day they become breakable;
// ciphertexts cannot be recalled.
//
// Collected: SOPS configuration and SOPS-encrypted files (age, PGP and KMS
// recipients), age recipient lists and age-encrypted files, Bitnami Sealed
// Secrets, JWK sets with encryption keys, and asymmetric KMS keys used for
// encryption or key agreement in Terraform (AWS and Google Cloud).
package datakeys

import (
	"bufio"
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// Exposure says where the ciphertext lives, which decides how urgent the
// finding is and whether the plaintext must also be replaced.
const (
	ExposureRepository = "repository" // committed: every clone, fork and backup holds it
	ExposureRuntime    = "runtime"    // made at run time; where it is stored is the customer's to say
)

type Finding struct {
	Rule, File, Subject, Current, Target, Status, Exposure, Reason string
	Line                                                           int
	// RotatePlaintext: re-encrypting is not enough, because the old
	// ciphertext stays in the repository's history.
	RotatePlaintext bool
}

// Recipient is one age recipient, classified.
type Recipient struct {
	Kind string // "age-x25519", "age-pq", "age-ssh", "age-tag", "age-tagpq", "invalid"
	Text string
}

// ClassifyAge decodes an age recipient. A post-quantum recipient must carry
// a valid MLKEM768-X25519 public key (1,216 bytes); a classic one 32 bytes.
func ClassifyAge(s string) Recipient {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "ssh-"):
		return Recipient{"age-ssh", s}
	case strings.HasPrefix(s, "age1tagpq1"):
		return Recipient{"age-tagpq", s}
	case strings.HasPrefix(s, "age1tag1"):
		return Recipient{"age-tag", s}
	}
	hrp, data, err := Bech32Decode(s)
	if err != nil {
		return Recipient{"invalid", s}
	}
	switch {
	case hrp == "age" && len(data) == 32:
		return Recipient{"age-x25519", s}
	case hrp == "age1pq" && len(data) == mlkem.EncapsulationKeySize768+32:
		if _, err := mlkem.NewEncapsulationKey768(data[:mlkem.EncapsulationKeySize768]); err != nil {
			return Recipient{"invalid", s}
		}
		return Recipient{"age-pq", s}
	}
	return Recipient{"invalid", s}
}

func postQuantum(kind string) bool { return kind == "age-pq" || kind == "age-tagpq" }

// classical reports whether a recipient kind wraps the data key with
// classical public-key cryptography.
func classical(kind string) bool {
	switch kind {
	case "age-x25519", "age-ssh", "age-tag", "pgp":
		return true
	}
	return false
}

var (
	reAgeRecip = regexp.MustCompile(`\bage1(?:pq1|tagpq1|tag1|)[02-9ac-hj-np-z]{20,}\b`)
	rePGPFP    = regexp.MustCompile(`(?i)\bfp\b["']?\s*:\s*["']?([0-9A-F]{40})\b|^\s*-?\s*pgp\s*:\s*["']?([0-9A-Fa-f, ]{40,})`)
	reKMSArn   = regexp.MustCompile(`arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:(?:key|alias)/[A-Za-z0-9/_-]+`)
	reGCPKMS   = regexp.MustCompile(`projects/[^/\s"']+/locations/[^/\s"']+/keyRings/[^/\s"']+/cryptoKeys/[^/\s"',]+`)
	reVault    = regexp.MustCompile(`hc_vault_transit_uri|vault_uri`)
	reAzure    = regexp.MustCompile(`azure_keyvault|vaultUrl|vault_url`)
)

func lineOf(src string, off int) int { return strings.Count(src[:off], "\n") + 1 }

// SOPSConfig reads .sops.yaml creation rules. Each rule is judged on its
// own: a rule whose recipients include anything classical leaves the data
// key readable through that recipient, even if a post-quantum recipient is
// listed beside it.
func SOPSConfig(rel, src string) []Finding {
	var out []Finding
	for _, r := range splitRules(src) {
		kinds := map[string]int{}
		var classic []string
		for _, m := range reAgeRecip.FindAllString(r.text, -1) {
			c := ClassifyAge(m)
			kinds[c.Kind]++
			if classical(c.Kind) {
				classic = append(classic, short(m))
			}
		}
		if n := countPGP(r.text); n > 0 {
			kinds["pgp"] += n
			classic = append(classic, "pgp×"+itoa(n))
		}
		pq := kinds["age-pq"] + kinds["age-tagpq"]
		sym := len(reKMSArn.FindAllString(r.text, -1)) + len(reGCPKMS.FindAllString(r.text, -1)) + len(reVault.FindAllString(r.text, -1)) + len(reAzure.FindAllString(r.text, -1))
		cur := describe(kinds, sym)
		switch {
		case len(classic) > 0 && pq > 0:
			out = append(out, Finding{Rule: "data.sops.pq-undermined", File: rel, Line: r.line, Subject: "creation rule " + r.name, Current: cur,
				Target: "post-quantum age recipients and KMS only", Status: "change", Exposure: ExposureRepository, RotatePlaintext: true,
				Reason: "the rule lists post-quantum recipients, but the data key is also wrapped for " + strings.Join(classic, ", ") + ", which a future quantum computer can unwrap"})
		case len(classic) > 0:
			out = append(out, Finding{Rule: "data.sops.classical-recipients", File: rel, Line: r.line, Subject: "creation rule " + r.name, Current: cur,
				Target: "age post-quantum recipients (age1pq1…), KMS kept", Status: "assisted", Exposure: ExposureRepository, RotatePlaintext: true,
				Reason: "new secrets under this rule are encrypted so that the copy in the repository can be decrypted later"})
		case kinds["invalid"] > 0:
			out = append(out, Finding{Rule: "data.sops.invalid-recipient", File: rel, Line: r.line, Subject: "creation rule " + r.name, Current: cur,
				Status: "fail", Exposure: ExposureRepository, Reason: "an age recipient does not decode; sops will refuse to encrypt"})
		}
	}
	return out
}

type rule struct {
	name, text string
	line       int
}

// splitRules cuts the creation_rules list into items at the indentation of
// its first item.
func splitRules(src string) []rule {
	lines := strings.Split(src, "\n")
	start := -1
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "creation_rules:") {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return []rule{{"(whole file)", src, 1}}
	}
	ind := -1
	var out []rule
	for i := start; i < len(lines); i++ {
		l := lines[i]
		t := strings.TrimLeft(l, " ")
		n := len(l) - len(t)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if ind < 0 && strings.HasPrefix(t, "- ") {
			ind = n
		}
		if n < ind && !strings.HasPrefix(t, "- ") {
			break
		}
		if n == ind && strings.HasPrefix(t, "- ") {
			name := itoa(len(out) + 1)
			if m := regexp.MustCompile(`path_regex\s*:\s*['"]?([^'"]+)`).FindStringSubmatch(l); m != nil {
				name = strings.TrimSpace(m[1])
			}
			out = append(out, rule{name: name, line: i + 1})
		}
		if len(out) > 0 {
			out[len(out)-1].text += l + "\n"
			if r := &out[len(out)-1]; r.name == itoa(len(out)) {
				if m := regexp.MustCompile(`path_regex\s*:\s*['"]?([^'"]+)`).FindStringSubmatch(l); m != nil {
					r.name = strings.TrimSpace(m[1])
				}
			}
		}
	}
	return out
}

func countPGP(s string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "- "))
		if strings.HasPrefix(t, "pgp:") {
			v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "pgp:")), `'">-|`)
			for _, f := range strings.Split(v, ",") {
				if len(strings.TrimSpace(f)) >= 16 {
					n++
				}
			}
		}
	}
	return n
}

// SOPSFile reads the metadata of a SOPS-encrypted YAML or JSON file: which
// recipients actually hold a wrapped copy of the data key. The age entries
// are opened far enough to read the stanza type, so a file that lists a
// post-quantum recipient but was wrapped with X25519 is caught.
func SOPSFile(rel, src string) []Finding {
	if !(strings.Contains(src, "sops:") || strings.Contains(src, `"sops"`)) || !strings.Contains(src, "mac") {
		return nil
	}
	kinds := map[string]int{}
	for _, blk := range armored(src) {
		for _, st := range StanzaTypes(blk) {
			kinds[stanzaKind(st)]++
		}
	}
	if len(kinds) == 0 { // no armored blocks readable: fall back to listed recipients
		for _, m := range reAgeRecip.FindAllString(src, -1) {
			kinds[ClassifyAge(m).Kind]++
		}
	}
	if m := regexp.MustCompile(`(?m)(?:^\s*fp:|"fp"\s*:)`).FindAllStringIndex(src, -1); len(m) > 0 {
		kinds["pgp"] += len(m)
	}
	sym := len(reKMSArn.FindAllString(src, -1)) + len(reGCPKMS.FindAllString(src, -1))
	var classic []string
	for k, n := range kinds {
		if classical(k) {
			classic = append(classic, k+"×"+itoa(n))
		}
	}
	sort.Strings(classic)
	if len(classic) == 0 {
		return nil
	}
	return []Finding{{Rule: "data.sops.file-classical", File: rel, Line: 1, Subject: "sops data key", Current: describe(kinds, sym),
		Target: "sops rotate with post-quantum recipients, then new secret values", Status: "assisted", Exposure: ExposureRepository, RotatePlaintext: true,
		Reason: "this file's data key is wrapped for " + strings.Join(classic, ", ") + "; the wrapped copy is in the repository's history"}}
}

func stanzaKind(t string) string {
	switch t {
	case "X25519":
		return "age-x25519"
	case "ssh-rsa", "ssh-ed25519":
		return "age-ssh"
	case "p256tag":
		return "age-tag"
	case "mlkem768x25519":
		return "age-pq"
	case "mlkem768p256tag":
		return "age-tagpq"
	case "scrypt":
		return "age-scrypt"
	}
	return "age-other:" + t
}

// armored returns the decoded contents of every age armor block.
func armored(src string) [][]byte {
	var out [][]byte
	const begin, end = "-----BEGIN AGE ENCRYPTED FILE-----", "-----END AGE ENCRYPTED FILE-----"
	for {
		i := strings.Index(src, begin)
		if i < 0 {
			return out
		}
		j := strings.Index(src[i:], end)
		if j < 0 {
			return out
		}
		body := src[i+len(begin) : i+j]
		body = strings.NewReplacer(`\n`, "", "\n", "", " ", "", "\t", "", `"`, "").Replace(body)
		if b, err := base64.StdEncoding.DecodeString(body); err == nil {
			out = append(out, b)
		}
		src = src[i+j+len(end):]
	}
}

// StanzaTypes lists the recipient stanza types in an age header.
func StanzaTypes(file []byte) []string {
	if !bytes.HasPrefix(file, []byte("age-encryption.org/v1\n")) {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(file))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "---") {
			break
		}
		if strings.HasPrefix(l, "-> ") {
			if f := strings.Fields(l[3:]); len(f) > 0 {
				out = append(out, f[0])
			}
		}
	}
	return out
}

// AgeFile judges a binary or armored .age file by its header.
func AgeFile(rel string, b []byte) []Finding {
	if bytes.HasPrefix(b, []byte("-----BEGIN AGE")) {
		if blk := armored(string(b)); len(blk) > 0 {
			b = blk[0]
		}
	}
	types := StanzaTypes(b)
	var classic []string
	for _, t := range types {
		if classical(stanzaKind(t)) {
			classic = append(classic, t)
		}
	}
	if len(classic) == 0 {
		return nil
	}
	return []Finding{{Rule: "data.age.file-classical", File: rel, Line: 1, Subject: "age file", Current: strings.Join(types, ","),
		Target: "re-encrypt to post-quantum recipients, then replace the content", Status: "assisted", Exposure: ExposureRepository, RotatePlaintext: true,
		Reason: "encrypted to " + strings.Join(classic, ", ") + "; the committed copy can be decrypted once X25519 or RSA falls"}}
}

// AgeRecipients judges a recipients file (one recipient per line).
func AgeRecipients(rel, src string) []Finding {
	var out []Finding
	for i, l := range strings.Split(src, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		c := ClassifyAge(t)
		switch {
		case classical(c.Kind):
			out = append(out, Finding{Rule: "data.age.classical-recipient", File: rel, Line: i + 1, Subject: short(t), Current: c.Kind,
				Target: "age1pq1… (age-keygen -pq)", Status: "assisted", Exposure: ExposureRuntime, Reason: "files encrypted to this recipient from now on are classical"})
		case c.Kind == "invalid" && strings.HasPrefix(t, "age1"):
			out = append(out, Finding{Rule: "data.age.invalid-recipient", File: rel, Line: i + 1, Subject: short(t), Current: "invalid", Status: "fail",
				Exposure: ExposureRuntime, Reason: "does not decode as an age recipient"})
		}
	}
	return out
}

var reSealed = regexp.MustCompile(`(?m)^kind:\s*SealedSecret\s*$`)

// SealedSecrets: the controller wraps each session key with RSA-OAEP; the
// project has no post-quantum mode, so the finding is blocked on the tool
// and the way out is a different tool.
func SealedSecrets(rel, src string) []Finding {
	var out []Finding
	for _, m := range reSealed.FindAllStringIndex(src, -1) {
		name := ""
		if n := regexp.MustCompile(`(?m)^\s+name:\s*(\S+)`).FindStringSubmatch(src[m[1]:]); n != nil {
			name = n[1]
		}
		out = append(out, Finding{Rule: "data.sealedsecrets.rsa-oaep", File: rel, Line: lineOf(src, m[0]), Subject: "SealedSecret " + name,
			Current: "RSA-OAEP (controller key)", Target: "SOPS with age post-quantum recipients, or an external secret store", Status: "blocked",
			Exposure: ExposureRepository, RotatePlaintext: true,
			Reason: "the sealed value is committed; Sealed Secrets has no post-quantum mode, so moving tools and replacing the secret are the remedy"})
	}
	return out
}

// JWKS: encryption keys in a JSON Web Key Set.
func JWKS(rel, src string) []Finding {
	var set struct {
		Keys []struct {
			Kty, Use, Alg, Kid, Crv string
		} `json:"keys"`
	}
	if json.Unmarshal([]byte(src), &set) != nil {
		return nil
	}
	var out []Finding
	for _, k := range set.Keys {
		enc := k.Use == "enc" || strings.HasPrefix(k.Alg, "RSA-OAEP") || strings.HasPrefix(k.Alg, "ECDH-ES") || k.Alg == "RSA1_5"
		if !enc || k.Kty == "oct" {
			continue
		}
		out = append(out, Finding{Rule: "data.jwe.classical-key", File: rel, Line: 1, Subject: "JWK " + k.Kid, Current: k.Kty + " " + k.Alg + k.Crv,
			Target: "ML-KEM for JOSE (draft; not yet standard)", Status: "blocked", Exposure: ExposureRuntime,
			Reason: "tokens encrypted to this key are classical; JOSE has no standard post-quantum KEM yet"})
	}
	return out
}

var (
	reTFRes  = regexp.MustCompile(`(?m)^resource\s+"(aws_kms_key|google_kms_crypto_key)"\s+"([^"]+)"\s*\{`)
	reTFAttr = regexp.MustCompile(`(?m)^\s*(customer_master_key_spec|key_spec|key_usage|purpose|algorithm)\s*=\s*"([^"]*)"`)
)

// Terraform finds KMS keys used for public-key encryption or key agreement.
func Terraform(rel, src string) []Finding {
	var out []Finding
	locs := reTFRes.FindAllStringSubmatchIndex(src, -1)
	for i, m := range locs {
		end := len(src)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		body := src[m[1]:end]
		attrs := map[string]string{}
		for _, a := range reTFAttr.FindAllStringSubmatch(body, -1) {
			attrs[a[1]] = a[2]
		}
		typ, name := src[m[2]:m[3]], src[m[4]:m[5]]
		spec := attrs["key_spec"]
		if spec == "" {
			spec = attrs["customer_master_key_spec"]
		}
		subj, line := typ+"."+name, lineOf(src, m[0])
		switch {
		case typ == "aws_kms_key" && strings.HasPrefix(spec, "RSA_") && attrs["key_usage"] == "ENCRYPT_DECRYPT":
			out = append(out, Finding{Rule: "data.kms.rsa-encryption", File: rel, Line: line, Subject: subj, Current: spec + " ENCRYPT_DECRYPT",
				Target: "ML_KEM_768, ENCAPSULATE_DECAPSULATE", Status: "assisted", Exposure: ExposureRuntime,
				Reason: "callers encrypt to the public key outside KMS; ML-KEM keys replace it, with callers moved to encapsulation and a local AEAD"})
		case typ == "aws_kms_key" && strings.HasPrefix(spec, "ECC_") && attrs["key_usage"] == "KEY_AGREEMENT":
			out = append(out, Finding{Rule: "data.kms.ecdh", File: rel, Line: line, Subject: subj, Current: spec + " KEY_AGREEMENT",
				Target: "ML_KEM_768, ENCAPSULATE_DECAPSULATE", Status: "assisted", Exposure: ExposureRuntime,
				Reason: "ECDH key agreement is classical"})
		case typ == "google_kms_crypto_key" && attrs["purpose"] == "ASYMMETRIC_DECRYPT":
			out = append(out, Finding{Rule: "data.kms.gcp-asymmetric-decrypt", File: rel, Line: line, Subject: subj, Current: "ASYMMETRIC_DECRYPT " + attrs["algorithm"],
				Target: "KEY_ENCAPSULATION with X-Wing or ML-KEM-768", Status: "assisted", Exposure: ExposureRuntime,
				Reason: "RSA-OAEP decryption keys are classical; Cloud KMS offers key encapsulation keys"})
		}
	}
	return out
}

func describe(kinds map[string]int, sym int) string {
	var parts []string
	for k, n := range kinds {
		parts = append(parts, k+"×"+itoa(n))
	}
	sort.Strings(parts)
	if sym > 0 {
		parts = append(parts, "kms×"+itoa(sym))
	}
	return strings.Join(parts, " ")
}

func short(s string) string {
	if len(s) > 24 {
		return s[:16] + "…" + s[len(s)-6:]
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
