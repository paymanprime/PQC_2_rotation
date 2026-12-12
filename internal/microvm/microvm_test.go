package microvm

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

func plan() Plan {
	return Plan{ID: "job-7f3a", Firecracker: "/usr/local/bin/firecracker", Kernel: "/var/lib/lab/vmlinux-6.1",
		Rootfs: "/var/lib/lab/rootfs-2027.06.ext4", Scratch: "/var/lib/lab/jobs/job-7f3a.ext4",
		VCPU: 2, MemMiB: 1024, UID: 10007, GID: 10007, ChrootBase: "/srv/jailer", CPUMax: "200000 100000", ResultPort: 52}
}

func TestBuild(t *testing.T) {
	b, err := Build(plan())
	if err != nil {
		t.Fatal(err)
	}
	j, _ := json.MarshalIndent(b.Config, "", " ")
	if b.Root != "/srv/jailer/firecracker/job-7f3a/root" || b.ResultSocket != "/srv/jailer/firecracker/job-7f3a/root/v.sock_52" {
		t.Fatal(b.Root, b.ResultSocket)
	}
	t.Logf("jailer argv: %s", strings.Join(b.Argv, " "))
	t.Logf("config.json (%d bytes):\n%s", len(j), j)

	// Each weakening is caught.
	cases := map[string]func(*Built, *Plan){
		"network interface": func(b *Built, _ *Plan) { b.Config.NetworkInterfaces = []any{map[string]string{"iface_id": "eth0"}} },
		"writable root":     func(b *Built, _ *Plan) { b.Config.Drives[0].IsReadOnly = false },
		"second rw disk":    func(b *Built, _ *Plan) { b.Config.Drives = append(b.Config.Drives, Drive{"x", "x.ext4", false, false}) },
		"absolute drive":    func(b *Built, _ *Plan) { b.Config.Drives[1].PathOnHost = "/dev/sda" },
		"root user":         func(_ *Built, p *Plan) { p.UID = 0 },
		"API socket":        func(b *Built, _ *Plan) { b.Argv = without(b.Argv, "--no-api") },
		"no seccomp":        func(b *Built, _ *Plan) { b.Argv = append(b.Argv, "--no-seccomp") },
		"no PID namespace":  func(b *Built, _ *Plan) { b.Argv = without(b.Argv, "--new-pid-ns") },
		"too big":           func(_ *Built, p *Plan) { p.MemMiB = 16384 },
		"SMT":               func(b *Built, _ *Plan) { b.Config.MachineConfig.SMT = true },
		"no panic reboot":   func(b *Built, _ *Plan) { b.Config.BootSource.BootArgs = "console=ttyS0" },
	}
	for name, f := range cases {
		bb, _ := Build(plan())
		bb.Config.Drives = append([]Drive{}, bb.Config.Drives...)
		p := plan()
		f(&bb, &p)
		if err := Check(bb, p); !errors.Is(err, ErrUnsafe) {
			t.Errorf("%s: not caught", name)
		}
	}
	if _, err := Build(Plan{ID: "../etc"}); err == nil {
		t.Fatal("path in job id accepted")
	}
	t.Logf("%d weakened configurations refused", len(cases))
}

func without(a []string, s string) (out []string) {
	for _, x := range a {
		if x != s {
			out = append(out, x)
		}
	}
	return
}

func TestResultFrames(t *testing.T) {
	var buf bytes.Buffer
	res := Result{Job: "job-7f3a", ExitCode: 0, Verdicts: json.RawMessage(`[{"client":"openssl-3.5","group":"X25519MLKEM768","ok":true}]`), Log: "ok"}
	if err := WriteResult(&buf, res); err != nil {
		t.Fatal(err)
	}
	frame := buf.Bytes()
	if got, err := ReadResult(bytes.NewReader(frame), "job-7f3a"); err != nil || got.ExitCode != 0 {
		t.Fatal(got, err)
	}
	huge := make([]byte, 4)
	binary.BigEndian.PutUint32(huge, MaxResult+1)
	bad := map[string][]byte{
		"other job":     frame,
		"truncated":     frame[:len(frame)-3],
		"oversized":     append(huge, 'x'),
		"zero length":   {0, 0, 0, 0},
		"unknown field": frameOf(`{"job":"job-7f3a","exit_code":0,"verdicts":[],"log":"","shell":"sh"}`),
		"trailing JSON": frameOf(`{"job":"job-7f3a","exit_code":0,"verdicts":[],"log":""}{}`),
		"not JSON":      frameOf(`<html>`),
	}
	for name, f := range bad {
		job := "job-7f3a"
		if name == "other job" {
			job = "job-0000"
		}
		if _, err := ReadResult(bytes.NewReader(f), job); !errors.Is(err, ErrResult) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func frameOf(s string) []byte {
	b := make([]byte, 4, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	return append(b, s...)
}

func TestHostReady(t *testing.T) {
	err := HostReady("/dev/kvm")
	t.Logf("this host: %v", err)
	if err == nil {
		t.Log("KVM present")
	}
}

func FuzzReadResult(f *testing.F) {
	var buf bytes.Buffer
	WriteResult(&buf, Result{Job: "j", Verdicts: json.RawMessage(`[]`)})
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		ReadResult(bytes.NewReader(b), "j")
	})
}

func TestCheckVersion(t *testing.T) {
	want := map[string]bool{"v1.12.0": false, "v1.13.1": false, "v1.13.2": false, "v1.14.0": false, "v1.14.3": false,
		"v1.14.4": true, "v1.15.0": false, "v1.15.1": true, "v1.16.0": true, "1.15.1": true, "latest": false}
	for v, ok := range want {
		err := CheckVersion(v)
		if (err == nil) != ok {
			t.Errorf("%s: %v", v, err)
		}
	}
	t.Logf("v1.14.3 refused: %v", CheckVersion("v1.14.3"))
}

// TestPinnedRelease: the release the lab installs has no known advisory.
func TestPinnedRelease(t *testing.T) {
	b, err := os.ReadFile("../../deploy/terraform/lab/main.tf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`variable "firecracker_release" \{\s*type\s*=\s*string\s*default\s*=\s*"([^"]+)"`).FindSubmatch(b)
	if m == nil {
		t.Fatal("firecracker_release not found")
	}
	if err := CheckVersion(string(m[1])); err != nil {
		t.Fatal(err)
	}
	t.Logf("lab installs firecracker %s", m[1])
}
