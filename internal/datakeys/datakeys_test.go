package datakeys

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/pqhpke"
)

// The classic recipient from age's README, a real string: it checks the
// Bech32 decoder against the reference implementation's output.
const readmeRecipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

func pqRecipient(t *testing.T) string {
	k, err := pqhpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return Bech32Encode("age1pq", k.PublicKey())
}

func TestClassifyAge(t *testing.T) {
	pq := pqRecipient(t)
	bad := []byte(pq)
	bad[len(bad)-3] = map[bool]byte{true: 'q', false: 'p'}[bad[len(bad)-3] != 'q']
	cases := map[string]string{readmeRecipient: "age-x25519", pq: "age-pq", string(bad): "invalid",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK": "age-ssh", readmeRecipient[:len(readmeRecipient)-1] + "x": "invalid"}
	for in, want := range cases {
		if got := ClassifyAge(in).Kind; got != want {
			t.Errorf("%s…: %s, want %s", in[:12], got, want)
		}
	}
	t.Logf("post-quantum recipient: %d characters (classic: %d)", len(pq), len(readmeRecipient))
}

func ageHeader(stanza string) string {
	h := "age-encryption.org/v1\n-> " + stanza + " c29tZWFyZw\nYm9keWJvZHlib2R5Ym9keWJvZHlib2R5Ym9keWJvZHlib2R5\n--- bWFjbWFjbWFjbWFj\n"
	return h + "\x00\x01payload"
}

func armor(b string) string {
	return "-----BEGIN AGE ENCRYPTED FILE-----\n" + base64.StdEncoding.EncodeToString([]byte(b)) + "\n-----END AGE ENCRYPTED FILE-----"
}

func TestSOPS(t *testing.T) {
	pq := pqRecipient(t)
	cfg := `creation_rules:
  - path_regex: secrets/prod/.*
    kms: arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
    age: >-
      ` + readmeRecipient + `
  - path_regex: secrets/mixed/.*
    age: ` + pq + `,` + readmeRecipient + `
    pgp: FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4
  - path_regex: secrets/pq/.*
    age: ` + pq + `
    kms: arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
  - path_regex: secrets/typo/.*
    age: age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq
`
	got := map[string]string{}
	for _, f := range SOPSConfig(".sops.yaml", cfg) {
		got[f.Subject] = f.Rule
		t.Logf("%-32s %-34s line %d  %s", f.Subject, f.Rule, f.Line, f.Current)
	}
	want := map[string]string{"creation rule secrets/prod/.*": "data.sops.classical-recipients",
		"creation rule secrets/mixed/.*": "data.sops.pq-undermined", "creation rule secrets/typo/.*": "data.sops.invalid-recipient"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}

	// Encrypted files: the stanza inside the armor decides, not the listed recipient.
	file := func(stanza, listed string) string {
		blk := strings.ReplaceAll(armor(ageHeader(stanza)), "\n", "\n            ")
		return "db_password: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\nsops:\n    age:\n        - recipient: " + listed +
			"\n          enc: |\n            " + blk + "\n    lastmodified: \"2027-01-01T00:00:00Z\"\n    mac: ENC[AES256_GCM,data:x]\n    version: 3.12.2\n"
	}
	if f := SOPSFile("secrets/prod/db.yaml", file("X25519", readmeRecipient)); len(f) != 1 || !f[0].RotatePlaintext {
		t.Fatalf("classic file: %+v", f)
	}
	if f := SOPSFile("secrets/pq/db.yaml", file("mlkem768x25519", pq)); len(f) != 0 {
		t.Fatalf("post-quantum file flagged: %+v", f)
	}
	if f := SOPSFile("secrets/pq/old.yaml", file("X25519", pq)); len(f) != 1 {
		t.Fatal("a file listing a post-quantum recipient but wrapped with X25519 was not caught")
	}
	t.Log("encrypted files: X25519 stanza flagged; mlkem768x25519 stanza clean; PQ recipient listed over an X25519 stanza flagged")
}

func TestOtherSources(t *testing.T) {
	if f := AgeFile("backup.tar.age", []byte(ageHeader("X25519"))); len(f) != 1 {
		t.Fatal("classic .age file")
	}
	if f := AgeFile("backup.tar.age", []byte(ageHeader("mlkem768x25519"))); len(f) != 0 {
		t.Fatal("post-quantum .age file flagged")
	}
	if f := AgeRecipients("recipients.txt", "# team\n"+readmeRecipient+"\n"+pqRecipient(t)+"\n"); len(f) != 1 || f[0].Line != 2 {
		t.Fatalf("recipients: %+v", f)
	}
	sealed := "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: db-creds\n  namespace: prod\nspec:\n  encryptedData:\n    password: AgBy3i4OJSWK\n"
	if f := SealedSecrets("k8s/db.yaml", sealed); len(f) != 1 || f[0].Status != "blocked" || f[0].Subject != "SealedSecret db-creds" {
		t.Fatalf("sealed: %+v", f)
	}
	jwks := `{"keys":[{"kty":"RSA","use":"enc","alg":"RSA-OAEP-256","kid":"enc-1"},{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-1"}]}`
	if f := JWKS("jwks.json", jwks); len(f) != 1 || f[0].Subject != "JWK enc-1" {
		t.Fatalf("jwks: %+v", f)
	}
	tf := `resource "aws_kms_key" "wrap" {
  customer_master_key_spec = "RSA_4096"
  key_usage                = "ENCRYPT_DECRYPT"
}
resource "aws_kms_key" "agree" {
  key_spec  = "ECC_NIST_P256"
  key_usage = "KEY_AGREEMENT"
}
resource "aws_kms_key" "data" {
  enable_key_rotation = true
}
resource "aws_kms_key" "kem" {
  key_spec  = "ML_KEM_768"
  key_usage = "ENCAPSULATE_DECAPSULATE"
}
resource "google_kms_crypto_key" "old" {
  purpose = "ASYMMETRIC_DECRYPT"
  version_template {
    algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"
  }
}
`
	var rules []string
	for _, f := range Terraform("kms.tf", tf) {
		rules = append(rules, f.Subject+"="+f.Rule)
	}
	want := "aws_kms_key.wrap=data.kms.rsa-encryption aws_kms_key.agree=data.kms.ecdh google_kms_crypto_key.old=data.kms.gcp-asymmetric-decrypt"
	if strings.Join(rules, " ") != want {
		t.Fatalf("terraform: %v", rules)
	}
}

func TestBech32RoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 32, 1216, 4000} {
		data := bytes.Repeat([]byte{0xa5}, n)
		h, d, err := Bech32Decode(Bech32Encode("age1pq", data))
		if err != nil || h != "age1pq" || !bytes.Equal(d, data) {
			t.Fatalf("n=%d: %v", n, err)
		}
	}
}

func FuzzClassifyAge(f *testing.F) {
	f.Add(readmeRecipient)
	f.Add("age1pq1qqqq")
	f.Fuzz(func(t *testing.T, s string) { ClassifyAge(s) })
}

func TestRotationCheck(t *testing.T) {
	kept := RotationCheck(map[string]string{"db_password": "a", "api_token": "b", "smtp": "c"}, map[string]string{"db_password": "a2", "api_token": "b", "smtp": "c3"})
	if len(kept) != 1 || kept[0] != "api_token" {
		t.Fatal(kept)
	}
	if len(SOPSPlan()) != 5 {
		t.Fatal("plan")
	}
}

// TestReplaceRecipients is step 2 of the SOPS plan as an edit: each form a
// rule's recipients take is replaced, KMS and comments are kept, and the
// result has no finding left on the rule.
func TestReplaceRecipients(t *testing.T) {
	pq1, pq2 := pqRecipient(t), pqRecipient(t)
	kms := "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	cfg := `# secrets for the platform team
creation_rules:
  # production: KMS and the on-call key
  - path_regex: secrets/prod/.*
    kms: ` + kms + `
    age: >-
      ` + readmeRecipient + `
    encrypted_regex: ^(data|stringData)$
  - path_regex: secrets/mixed/.*
    age: ` + pq1 + `,` + readmeRecipient + `
    pgp: FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4
  - pgp: >-
      FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4,
      D7229043384BCC60326C6FB9D8720D957C3D3074
    path_regex: secrets/pgp-only/.*
  - path_regex: secrets/pq/.*
    age: ` + pq1 + `
`
	lineOfRule := func(src, name string) int {
		for _, r := range splitRules(src) {
			if r.name == name {
				return r.line
			}
		}
		t.Fatalf("no rule %s", name)
		return 0
	}
	src := cfg
	for _, name := range []string{"secrets/prod/.*", "secrets/mixed/.*", "secrets/pgp-only/.*"} {
		out, err := ReplaceRecipients(src, lineOfRule(src, name), []string{pq2})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		src = out
	}
	if fs := SOPSConfig(".sops.yaml", src); len(fs) != 0 {
		t.Fatalf("findings left:\n%s\n%+v", src, fs)
	}
	for _, want := range []string{"# secrets for the platform team", "# production: KMS and the on-call key", "kms: " + kms,
		"encrypted_regex: ^(data|stringData)$", "age: " + pq1 + "," + pq2, "  - path_regex: secrets/pq/.*\n    age: " + pq1 + "\n"} {
		if !strings.Contains(src, want) {
			t.Errorf("lost %q:\n%s", want, src)
		}
	}
	if strings.Contains(src, "pgp:") || strings.Contains(src, readmeRecipient) {
		t.Errorf("classical recipients left:\n%s", src)
	}
	if !strings.Contains(src, "  - path_regex: secrets/pgp-only/.*\n    age: "+pq2) {
		t.Errorf("the rule that opened with pgp lost its dash:\n%s", src)
	}
	t.Logf("three rules moved to post-quantum recipients; %d lines before, %d after", strings.Count(cfg, "\n"), strings.Count(src, "\n"))
	// Refusals.
	if _, err := ReplaceRecipients(cfg, lineOfRule(cfg, "secrets/prod/.*"), []string{readmeRecipient}); err == nil {
		t.Error("a classical recipient was accepted as the replacement")
	}
	if _, err := ReplaceRecipients(cfg, 2, []string{pq2}); err == nil {
		t.Error("a line that starts no rule was accepted")
	}
	groups := "creation_rules:\n  - path_regex: x\n    key_groups:\n      - age:\n          - " + readmeRecipient + "\n"
	if _, err := ReplaceRecipients(groups, 2, []string{pq2}); err == nil {
		t.Error("key groups were edited")
	}
}

// FuzzReplaceRecipients: any .sops.yaml a repository holds is edited or
// refused, never a panic, and an edit leaves no classical age recipient in
// the rule it changed.
func FuzzReplaceRecipients(f *testing.F) {
	k, _ := pqhpke.GenerateKey()
	pq := Bech32Encode("age1pq", k.PublicKey())
	f.Add("creation_rules:\n  - path_regex: a/.*\n    age: "+readmeRecipient+"\n", 2)
	f.Add("creation_rules:\n  - pgp: >-\n      FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4\n    path_regex: b\n", 2)
	f.Add("creation_rules:\n- age\n- age:\n", 2)
	f.Fuzz(func(t *testing.T, src string, line int) {
		out, err := ReplaceRecipients(src, line, []string{pq})
		if err != nil {
			return
		}
		for _, r := range splitRules(out) {
			if r.line == line && strings.Contains(r.text, readmeRecipient) {
				t.Fatalf("classical recipient left in the edited rule:\n%s", out)
			}
		}
	})
}
