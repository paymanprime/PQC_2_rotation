package pqhpke

import (
	"bytes"
	"crypto/hpke"
	"testing"
)

// TestAgainstStandardLibrary: Go 1.26 added crypto/hpke with the same KEM.
// The product's exports are sealed with the standard library; this package
// stays as the second implementation it is tested against. Both directions,
// both AES sizes, keys from the same 32-byte seed.
func TestAgainstStandardLibrary(t *testing.T) {
	k, _ := GenerateKey()
	kem := hpke.MLKEM768X25519()
	if kem.ID() != KEMXWing {
		t.Fatalf("KEM id %#x", kem.ID())
	}
	stdPriv, err := kem.NewPrivateKey(k.Seed())
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := stdPriv.PublicKey().Bytes()
	if !bytes.Equal(pubBytes, k.PublicKey()) {
		t.Fatal("the same seed gives different public keys")
	}
	stdPub, err := kem.NewPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	info, msg := []byte("autopilot audit export v1|t|1|2"), []byte(`{"seq":1}`)
	for _, a := range []struct {
		id   uint16
		aead hpke.AEAD
	}{{AEADAES128GCM, hpke.AES128GCM()}, {AEADAES256GCM, hpke.AES256GCM()}} {
		s := Suite{a.id}
		ours, _ := s.Seal(k.PublicKey(), info, nil, msg)
		if got, err := hpke.Open(stdPriv, hpke.HKDFSHA256(), a.aead, info, ours); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("aead %d: the standard library did not open ours: %v", a.id, err)
		}
		std, err := hpke.Seal(stdPub, hpke.HKDFSHA256(), a.aead, info, msg)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := s.Open(k, info, nil, std); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("aead %d: ours did not open the standard library's: %v", a.id, err)
		}
		if _, err := s.Open(k, []byte("other info"), nil, std); err == nil {
			t.Fatal("opened with another info string")
		}
	}
}
