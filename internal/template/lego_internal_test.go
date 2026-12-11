package template

import (
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/queue"
)

func TestLegoKeepsCase(t *testing.T) {
	it := queue.Item{Target: "rsa3072", Finding: collect.Finding{Client: "lego", Line: 1, Meta: map[string]string{"end_line": "1"}}}
	for in, want := range map[string]string{
		"lego --key-type EC256 run":     "lego --key-type RSA3072 run",
		"lego -k ec256 renew":           "lego -k rsa3072 renew",
		"lego --key-type=\"EC256\" run": "lego --key-type=\"RSA3072\" run",
		"lego --dns route53 run":        "lego --key-type rsa3072 --dns route53 run",
	} {
		got, err := legoEdit(in, it)
		if err != nil || got != want {
			t.Errorf("%q: got %q, want %q (%v)", in, got, want, err)
		}
	}
}
