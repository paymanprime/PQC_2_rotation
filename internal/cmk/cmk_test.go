package cmk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

func TestCustomerManagedKeys(t *testing.T) {
	ctx := context.Background()
	k1, k2 := "arn:aws:kms:us-east-1:111122223333:key/k1", "arn:aws:kms:us-east-1:111122223333:key/k2"
	kms := newFake(k1, k2)
	now := time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC)
	var lost, back []string
	kr := &Keyring{KMS: kms, Now: func() time.Time { return now }, MaxAge: 5 * time.Minute, MaxUses: 1000,
		OnUnavailable: func(tenant, key string) { lost = append(lost, tenant) },
		OnRestored:    func(tenant, key string) { back = append(back, tenant) }}
	acme := Tenant{"t-acme", k1}
	other := Tenant{"t-other", k1} // same key ARN, another tenant: the encryption context differs

	// 300 objects, one data key, one KMS call.
	var envs []Envelope
	for i := 0; i < 300; i++ {
		e, err := kr.Seal(ctx, acme, "repo-snapshot", "obj-"+string(rune('a'+i%26)), []byte("config bytes"))
		if err != nil {
			t.Fatal(err)
		}
		envs = append(envs, e)
	}
	if kr.Calls() != 1 {
		t.Fatalf("%d KMS calls for 300 objects", kr.Calls())
	}
	pt, err := kr.Open(ctx, acme, "repo-snapshot", "obj-a", envs[0])
	if err != nil || !bytes.Equal(pt, []byte("config bytes")) {
		t.Fatal(err)
	}
	// Misuse is refused: another object, purpose or tenant.
	for name, f := range map[string]func() error{
		"another object":  func() error { _, err := kr.Open(ctx, acme, "repo-snapshot", "obj-b", envs[0]); return err },
		"another purpose": func() error { _, err := kr.Open(ctx, acme, "evidence", "obj-a", envs[0]); return err },
		"another tenant":  func() error { _, err := kr.Open(ctx, other, "repo-snapshot", "obj-a", envs[0]); return err },
	} {
		if err := f(); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The customer disables the key. Within the cache window reads still
	// work; after it, every read fails closed and the tenant is told once.
	kms.disabled[k1] = true
	now = now.Add(4 * time.Minute)
	if _, err := kr.Open(ctx, acme, "repo-snapshot", "obj-a", envs[0]); err != nil {
		t.Fatalf("within the window: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := kr.Open(ctx, acme, "repo-snapshot", "obj-a", envs[0]); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("after the window: %v", err)
	}
	if _, err := kr.Seal(ctx, acme, "repo-snapshot", "new", []byte("x")); !errors.Is(err, ErrUnavailable) {
		t.Fatal("sealed under a disabled key")
	}
	if len(lost) != 1 {
		t.Fatalf("tenant told %d times, want once per outage", len(lost))
	}
	t.Logf("revocation: reads continued for at most %v (the cache window), then failed closed; the tenant was told %d time", kr.MaxAge, len(lost))

	// Policy edits behave the same way as disabling.
	kms.disabled[k1] = false
	if _, err := kr.Open(ctx, acme, "repo-snapshot", "obj-a", envs[0]); err != nil {
		t.Fatal("restored key")
	}
	if len(back) != 1 {
		t.Fatalf("tenant told of the restored key %d times, want once", len(back))
	}
	kms.denied[k1] = true
	now = now.Add(6 * time.Minute)
	if _, err := kr.Open(ctx, acme, "repo-snapshot", "obj-a", envs[0]); !errors.Is(err, ErrUnavailable) {
		t.Fatal("policy removal not honoured")
	}
	kms.denied[k1] = false

	// Key change: new objects use k2; old ones still open, and rewrap moves them.
	acme.KeyARN = k2
	moved, err := kr.Rewrap(ctx, acme, "repo-snapshot", "obj-a", envs[0])
	if err != nil || moved.Key != k2 {
		t.Fatal("rewrap", err)
	}
	kms.disabled[k1] = true
	now = now.Add(6 * time.Minute)
	if _, err := kr.Open(ctx, acme, "repo-snapshot", "obj-a", moved); err != nil {
		t.Fatal("moved object should not need the old key")
	}
	t.Logf("KMS calls in all: %d; CloudTrail entries the customer sees: %d", kr.Calls(), len(kms.log))
}

// TestCustomerPolicyTemplate: the policy handed to customers names the
// tenant condition and nothing broader than the two operations.
func TestCustomerPolicyTemplate(t *testing.T) {
	b, err := os.ReadFile("../../deploy/customer/cmk-key-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Statement []struct {
			Sid       string
			Action    any
			Condition map[string]map[string]any
		}
	}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	s := p.Statement[1]
	acts, _ := s.Action.([]any)
	if len(acts) != 2 || s.Condition["StringEquals"]["kms:EncryptionContext:tenant"] != "${TENANT_ID}" {
		t.Fatalf("%+v", s)
	}
}
