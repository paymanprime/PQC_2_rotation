package seal

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
)

func key() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func TestSeal(t *testing.T) {
	old := "k2026:" + key()
	k1, err := Parse(old)
	if err != nil {
		t.Fatal(err)
	}
	s, err := k1.Seal("gitlab:t1:c1", []byte("glpat-secret"))
	if err != nil || bytes.Contains(s, []byte("glpat")) {
		t.Fatalf("%v %x", err, s)
	}
	if pt, err := k1.Open("gitlab:t1:c1", s); err != nil || string(pt) != "glpat-secret" {
		t.Fatal(pt, err)
	}
	// Another owner, a flipped bit, a truncated value: none opens.
	if _, err := k1.Open("gitlab:t2:c1", s); !errors.Is(err, ErrOpen) {
		t.Fatal("opened for another owner")
	}
	bad := append([]byte{}, s...)
	bad[len(bad)-1] ^= 1
	for _, v := range [][]byte{bad, s[:10], nil, {9, 0}} {
		if _, err := k1.Open("gitlab:t1:c1", v); !errors.Is(err, ErrOpen) {
			t.Fatalf("opened %x", v)
		}
	}
	// Rotation: a new key seals, the old one still opens old values.
	k2, err := Parse("k2027:" + key() + "," + old)
	if err != nil || k2.Current() != "k2027" {
		t.Fatal(err)
	}
	if pt, err := k2.Open("gitlab:t1:c1", s); err != nil || string(pt) != "glpat-secret" {
		t.Fatal("rotation lost the old key")
	}
	s2, _ := k2.Seal("o", []byte("x"))
	if _, err := k1.Open("o", s2); !errors.Is(err, ErrOpen) {
		t.Fatal("the old ring opened a value sealed with a key it does not have")
	}
	for _, in := range []string{"", "k:short", "bad id:" + key(), "k:" + key() + ",k:" + key(), "nocolon"} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	var none *Keys
	if _, err := none.Seal("o", nil); !errors.Is(err, ErrNoKey) {
		t.Fatal("nil ring sealed")
	}
}
