package evidence

import (
	"bytes"
	"testing"
)

// FuzzCanonical: never panics, the output is valid canonical JSON, and
// canonicalising twice changes nothing.
func FuzzCanonical(f *testing.F) {
	for _, s := range []string{`{"b":1,"a":[1e30,4.50,"€"]}`, `[null,true,false,-0,0.000001]`, `"😀"`, `{"\u0080":1,"דּ":2}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Canonical(b)
		if err != nil {
			return
		}
		c2, err := Canonical(c)
		if err != nil || !bytes.Equal(c, c2) {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", b, c, c2, err)
		}
	})
}
