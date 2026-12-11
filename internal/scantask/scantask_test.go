package scantask

import (
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

// TestEnvRoundTrip: what the dispatcher puts in the task's environment is
// what the task reads back, answers included; unknown versions are left out.
func TestEnvRoundTrip(t *testing.T) {
	in := scanjob.Input{Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), Margin: 7 * 24 * time.Hour,
		OpenSSL: kex.ParseOpenSSL("3.5.1"), SSH: kex.ParseOpenSSH("9.6"), Go: [2]int{1, 25}}
	e := EnvFor("https://a", "https://r", in)
	env := map[string]string{}
	for _, p := range e.Pairs() {
		env[p["name"]] = p["value"]
	}
	got, err := FromEnviron(func(k string) string { return env[k] }).Input()
	if err != nil {
		t.Fatal(err)
	}
	if !got.Now.Equal(in.Now) || got.Margin != in.Margin || got.OpenSSL != in.OpenSSL || got.SSH != in.SSH || got.Go != in.Go {
		t.Fatalf("round trip: %+v", got)
	}
	bare := EnvFor("https://a", "https://r", scanjob.Input{Now: in.Now, Margin: in.Margin})
	if n := len(bare.Pairs()); n != 4 {
		t.Fatalf("%d variables for a scan with no answers", n)
	}
}
