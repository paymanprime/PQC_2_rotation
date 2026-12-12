package pqhpke

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os/exec"
	"testing"
)

func py(t *testing.T, op string, k *PrivateKey, aead string, info, in []byte) ([]byte, error) {
	ms, xs, _ := Expand(k.Seed())
	cmd := exec.Command("python3", "-I", "testdata/pyhpke.py", op, hex.EncodeToString(ms), hex.EncodeToString(xs), aead, hex.EncodeToString(info))
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New(stderr.String())
	}
	return out, nil
}

// TestInteropWithPython: messages sealed by this package open in Python's
// cryptography (OpenSSL-backed HPKE), and the reverse, for both AEADs.
func TestInteropWithPython(t *testing.T) {
	if exec.Command("python3", "-I", "-c", "from cryptography.hazmat.primitives import hpke; hpke.KEM.MLKEM768_X25519").Run() != nil {
		t.Skip("python3 cryptography with HPKE not available")
	}
	k, _ := GenerateKey()
	info := []byte("autopilot audit export v1")
	msg := []byte(`{"seq":1,"event":"sso.enforced","tenant":"t-acme"}`)
	for _, a := range []struct {
		id   uint16
		name string
	}{{AEADAES128GCM, "128"}, {AEADAES256GCM, "256"}} {
		s := Suite{a.id}
		sealed, err := s.Seal(k.PublicKey(), info, nil, msg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := py(t, "open", k, a.name, info, sealed)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("Go to Python, AES-%s: %v", a.name, err)
		}
		fromPy, err := py(t, "seal", k, a.name, info, msg)
		if err != nil {
			t.Fatal(err)
		}
		back, err := s.Open(k, info, nil, fromPy)
		if err != nil || !bytes.Equal(back, msg) {
			t.Fatalf("Python to Go, AES-%s: %v", a.name, err)
		}
		if _, err := s.Open(k, []byte("other info"), nil, fromPy); !errors.Is(err, ErrOpen) {
			t.Fatal("wrong info accepted")
		}
		t.Logf("AES-%s-GCM: Go sealed %d bytes, Python opened it; Python sealed %d bytes, Go opened it", a.name, len(sealed), len(fromPy))
	}
	// Tampering with either half of enc, or with the ciphertext, is caught.
	s := Suite{AEADAES128GCM}
	sealed, _ := s.Seal(k.PublicKey(), info, nil, msg)
	for _, at := range []int{10, EncSize - 5, len(sealed) - 1} {
		bad := append([]byte{}, sealed...)
		bad[at] ^= 1
		if _, err := s.Open(k, info, nil, bad); !errors.Is(err, ErrOpen) {
			t.Fatalf("tampered byte %d accepted", at)
		}
	}
	other, _ := GenerateKey()
	if _, err := s.Open(other, info, nil, sealed); !errors.Is(err, ErrOpen) {
		t.Fatal("another key opened it")
	}
	t.Logf("sizes: public key %d, enc %d, overhead per message %d bytes", len(k.PublicKey()), EncSize, EncSize+16)
}

func TestDeterministicKeys(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	a, _ := NewPrivateKey(seed)
	b, _ := NewPrivateKey(seed)
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) || len(a.PublicKey()) != PublicKeySize {
		t.Fatal("seed does not determine the key")
	}
	if _, err := NewPrivateKey(seed[:31]); err == nil {
		t.Fatal("short seed accepted")
	}
}
