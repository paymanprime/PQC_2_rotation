package hostkey

import (
	"strings"
	"testing"
	"time"
)

const cfg = `# managed by ansible
Port 22
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_rsa_key
PasswordAuthentication no
Match User deploy
    ForceCommand /usr/local/bin/deploy
`

func TestStages(t *testing.T) {
	s1, err := AddHostKey(cfg, "/etc/ssh/ssh_host_ed25519_key")
	if err != nil || !strings.Contains(s1, "HostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\nPasswordAuthentication") {
		t.Fatalf("%v\n%s", err, s1)
	}
	if again, _ := AddHostKey(s1, "/etc/ssh/ssh_host_ed25519_key"); again != s1 {
		t.Fatal("stage 1 not idempotent")
	}
	s3, err := RemoveHostKey(s1, "/etc/ssh/ssh_host_ecdsa_key")
	if err != nil || strings.Contains(s3, "ecdsa") || !strings.Contains(s3, "Match User deploy\n    ForceCommand") {
		t.Fatalf("%v\n%s", err, s3)
	}
	if _, err := RemoveHostKey("HostKey /k\n", "/k"); err == nil {
		t.Fatal("removed the only key")
	}
	if _, err := AddHostKey("Port 22\n", "/k"); err == nil {
		t.Fatal("added to a config with default keys")
	}
}

func TestReadiness(t *testing.T) {
	stage1 := time.Date(2027, 4, 1, 12, 0, 0, 0, time.UTC)
	lines := []string{
		"2027-03-20T08:00:00+00:00 bastion sshd[811]: Accepted publickey for deploy from 10.0.0.5 port 50022 ssh2: ED25519 SHA256:aaa",
		"2027-03-25T09:00:00+00:00 bastion sshd[812]: Accepted publickey for ci from 10.0.0.9 port 50023 ssh2: ECDSA SHA256:bbb",
		"2027-04-02T10:00:00+00:00 bastion sshd[813]: Accepted publickey for deploy from 10.0.0.5 port 50024 ssh2: ED25519 SHA256:aaa",
		"Apr  3 11:00:00 bastion sshd[814]: Accepted password for alice from 10.0.0.7 port 50025 ssh2",
		"2026-11-01T00:00:00+00:00 bastion sshd[1]: Accepted publickey for old from 10.0.0.1 port 1 ssh2: RSA SHA256:zzz",
	}
	s := ParseAccepted(lines, 2027, time.Time{})
	r := Ready(s, stage1, 90*24*time.Hour)
	if r.Known != 3 || r.Updated != 2 || r.Ready || len(r.Remaining) != 1 || r.Remaining[0] != "ci SHA256:bbb" {
		t.Fatalf("%+v", r)
	}
	s = append(s, ParseAccepted([]string{"2027-04-05T00:00:00Z h sshd[9]: Accepted publickey for ci from 10.0.0.9 port 1 ssh2: ECDSA SHA256:bbb"}, 2027, time.Time{})...)
	if r = Ready(s, stage1, 90*24*time.Hour); !r.Ready {
		t.Fatalf("%+v", r)
	}
}

func TestNewKeyType(t *testing.T) {
	if NewKeyType(10, 6, true, false) != "ssh-mldsa44-ed25519" || NewKeyType(10, 6, false, false) != "ssh-ed25519" ||
		NewKeyType(9, 6, false, true) != "ecdsa-sha2-nistp384" {
		t.Fatal("key type")
	}
}
