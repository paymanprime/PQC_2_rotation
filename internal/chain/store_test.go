package chain

import (
	"os"
	"testing"
)

// The golden numbers describe Chrome Root Store version 45 as fetched on
// 10 December 2026. A newer store will fail this test on purpose, so that a
// person reviews the change before it ships.
func TestChromeRootStore(t *testing.T) {
	certs, err := os.ReadFile("chromeroots/root_store.certs")
	if err != nil {
		t.Fatal(err)
	}
	proto, err := os.ReadFile("chromeroots/root_store.textproto")
	if err != nil {
		t.Fatal(err)
	}
	s, err := LoadChrome(certs, proto)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	var p256, constrained int
	for _, a := range s.Anchors {
		counts[KeyType(a.Cert)]++
		if IsP256(a.Cert) {
			p256++
			t.Logf("P-256 root: %s (constrained %v)", a.Cert.Subject, a.Constrained)
		}
		if a.Constrained {
			constrained++
		}
	}
	t.Logf("version %d, %d anchors, %d constrained, by key: %v", s.Version, len(s.Anchors), constrained, counts)
	if s.Version != 45 || len(s.Anchors) != 95 || p256 != 3 {
		t.Fatalf("unexpected store: version %d, %d anchors, %d P-256", s.Version, len(s.Anchors), p256)
	}
}
