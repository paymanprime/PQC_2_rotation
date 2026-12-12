package civerify

import (
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/datakeys"
	"github.com/paymanprime/rotation_pqc/internal/pqhpke"
)

// TestJudgeDataKeys: the CI check on changes to SOPS configuration.
func TestJudgeDataKeys(t *testing.T) {
	classic := "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
	k, _ := pqhpke.GenerateKey()
	pq := datakeys.Bech32Encode("age1pq", k.PublicKey())
	cfg := func(age string) string {
		return "creation_rules:\n  - path_regex: secrets/.*\n    age: " + age + "\n    kms: arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab\n"
	}
	cases := []struct {
		name       string
		base, head string
		verdict    Verdict
	}{
		{"move a rule to post-quantum recipients", cfg(classic), cfg(pq), Pass},
		{"add a classical recipient beside a post-quantum one", cfg(pq), cfg(pq + "," + classic), Fail},
		{"add a classical rule to a clean file", cfg(pq), cfg(pq) + "  - path_regex: dev/.*\n    age: " + classic + "\n", Fail},
		{"typo in a post-quantum recipient", cfg(pq), cfg(typo(pq)), Fail},
	}
	for _, c := range cases {
		r, err := Judge(tree(t, map[string]string{".sops.yaml": c.base}), tree(t, map[string]string{".sops.yaml": c.head}), in)
		if err != nil {
			t.Fatal(err)
		}
		detail := ""
		for _, it := range r.Items {
			detail += string(it.Outcome) + " " + it.Subject + "; "
		}
		t.Logf("%-52s %-6s %s", c.name, r.Verdict, detail)
		if r.Verdict != c.verdict {
			t.Errorf("%s: %s, want %s", c.name, r.Verdict, c.verdict)
		}
	}
}

// typo changes the recipient's last character to another valid one, so
// the checksum fails (the starter's test replaced it with "q", which
// changed nothing when the key's last character was already "q").
func typo(r string) string {
	c := byte('q')
	if r[len(r)-1] == c {
		c = 'p'
	}
	return r[:len(r)-1] + string(c)
}
