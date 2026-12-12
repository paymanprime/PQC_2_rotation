package kex

import "testing"

func TestGCPProviderOK(t *testing.T) {
	for c, want := range map[string]bool{"~> 7.34": true, ">= 7.34.0": true, "~> 8.0": true, "~> 7.33": false, "= 7.34.1": true, "~> 6.0": false, "": false, ">= 7": false, "garbage": false} {
		if GCPProviderOK(c) != want {
			t.Errorf("%q: %v", c, !want)
		}
	}
}
