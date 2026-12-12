// Package microvm runs lab rehearsals in Firecracker microVMs instead of
// gVisor containers (S5.7). It builds the jailer command line and the
// Firecracker configuration for one job, checks them against the lab's
// isolation rules before anything starts, and reads the job's result from
// the guest over vsock.
//
// Firecracker is started only through the jailer (chroot, unprivileged
// uid/gid, new PID namespace, cgroup limits), with --no-api so no control
// socket exists, a read-only root disk, a fresh scratch disk per job, and
// no network interface: the rehearsal's TLS servers and clients talk over
// the guest's loopback. The result comes back over vsock.
package microvm

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Plan is one rehearsal job.
type Plan struct {
	ID          string // job id; becomes the jailer id and the chroot name
	Firecracker string // host path of the firecracker binary
	Kernel      string // host path of the guest kernel (uncompressed vmlinux)
	Rootfs      string // host path of the read-only root image (ext4)
	Scratch     string // host path of this job's scratch image, created empty for the job
	VCPU        int
	MemMiB      int
	UID, GID    int
	ChrootBase  string // e.g. /srv/jailer
	CPUMax      string // cgroup v2 cpu.max, e.g. "200000 100000" (2 CPUs)
	ResultPort  uint32 // vsock port the guest connects to with its result
}

// Drive, MachineConfig, BootSource, Vsock and Config mirror Firecracker's
// --config-file format.
type Drive struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsRootDevice bool   `json:"is_root_device"`
	IsReadOnly   bool   `json:"is_read_only"`
}

type MachineConfig struct {
	VCPUCount  int  `json:"vcpu_count"`
	MemSizeMiB int  `json:"mem_size_mib"`
	SMT        bool `json:"smt"`
}

type BootSource struct {
	KernelImagePath string `json:"kernel_image_path"`
	BootArgs        string `json:"boot_args"`
}

type Vsock struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
}

type Config struct {
	BootSource        BootSource    `json:"boot-source"`
	Drives            []Drive       `json:"drives"`
	MachineConfig     MachineConfig `json:"machine-config"`
	NetworkInterfaces []any         `json:"network-interfaces"`
	Vsock             *Vsock        `json:"vsock,omitempty"`
}

// Link is a host file the jailer's chroot must contain before start.
type Link struct{ From, To string }

// Built is everything needed to start one job.
type Built struct {
	Argv         []string // jailer command line
	Config       Config   // written to <chroot>/config.json
	Links        []Link   // files hard-linked into the chroot
	Root         string   // the chroot directory on the host
	ResultSocket string   // host path the result connection arrives on
}

const bootArgs = "console=ttyS0 reboot=k panic=1 pci=off quiet ro init=/sbin/lab-init"

var idRE = regexp.MustCompile(`^[a-zA-Z0-9-]{1,64}$`)

// Build turns a plan into the jailer command line and Firecracker config.
// Paths inside the config are relative to the chroot, as the jailer
// requires.
func Build(p Plan) (Built, error) {
	if !idRE.MatchString(p.ID) {
		return Built{}, fmt.Errorf("microvm: job id %q", p.ID)
	}
	root := filepath.Join(p.ChrootBase, filepath.Base(p.Firecracker), p.ID, "root")
	b := Built{Root: root}
	b.Links = []Link{{p.Kernel, "vmlinux"}, {p.Rootfs, "rootfs.ext4"}, {p.Scratch, "scratch.ext4"}}
	b.Config = Config{
		BootSource: BootSource{"vmlinux", bootArgs},
		Drives: []Drive{
			{"rootfs", "rootfs.ext4", true, true},
			{"scratch", "scratch.ext4", false, false},
		},
		MachineConfig:     MachineConfig{p.VCPU, p.MemMiB, false},
		NetworkInterfaces: []any{},
		Vsock:             &Vsock{3, "v.sock"},
	}
	b.ResultSocket = filepath.Join(root, "v.sock") + "_" + strconv.FormatUint(uint64(p.ResultPort), 10)
	b.Argv = []string{"jailer",
		"--id", p.ID,
		"--exec-file", p.Firecracker,
		"--uid", strconv.Itoa(p.UID), "--gid", strconv.Itoa(p.GID),
		"--chroot-base-dir", p.ChrootBase,
		"--cgroup-version", "2",
		"--cgroup", "cpu.max=" + p.CPUMax,
		"--cgroup", "memory.max=" + strconv.Itoa((p.MemMiB+128)*1024*1024),
		"--cgroup", "pids.max=64",
		"--resource-limit", "no-file=256",
		"--resource-limit", "fsize=" + strconv.Itoa(2<<30),
		"--new-pid-ns",
		"--",
		"--config-file", "config.json",
		"--no-api",
		"--level", "Warning",
	}
	return b, Check(b, p)
}

var ErrUnsafe = errors.New("microvm: configuration breaks an isolation rule")

// Check enforces the lab's isolation rules on a built job. It runs on
// every job, so a later edit to Build cannot quietly weaken a VM.
func Check(b Built, p Plan) error {
	var bad []string
	add := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }
	if len(b.Config.NetworkInterfaces) != 0 {
		add("guest has a network interface")
	}
	roots, rw := 0, 0
	for _, d := range b.Config.Drives {
		if d.IsRootDevice {
			roots++
			if !d.IsReadOnly {
				add("root disk writable")
			}
		} else if !d.IsReadOnly {
			rw++
		}
		if filepath.IsAbs(d.PathOnHost) || strings.Contains(d.PathOnHost, "..") {
			add("drive %s path %q is outside the chroot", d.DriveID, d.PathOnHost)
		}
	}
	if roots != 1 || rw > 1 {
		add("want one read-only root and at most one writable scratch disk, got %d roots and %d writable", roots, rw)
	}
	if p.UID == 0 || p.GID == 0 {
		add("runs as root")
	}
	if p.VCPU < 1 || p.VCPU > 4 || p.MemMiB < 256 || p.MemMiB > 4096 {
		add("size %d vCPU / %d MiB outside the lab's limits", p.VCPU, p.MemMiB)
	}
	if b.Config.MachineConfig.SMT {
		add("SMT on")
	}
	if b.Config.Vsock == nil || b.Config.Vsock.GuestCID < 3 {
		add("no vsock, or a reserved guest CID")
	}
	args := " " + strings.Join(b.Argv, " ") + " "
	for _, must := range []string{" --no-api ", " --new-pid-ns ", " --cgroup cpu.max=", " --cgroup memory.max=", " --cgroup pids.max="} {
		if !strings.Contains(args, must) {
			add("jailer/firecracker argument%s missing", strings.TrimRight(must, "="))
		}
	}
	for _, never := range []string{" --no-seccomp ", " --seccomp-filter ", " --netns ", " --api-sock "} {
		if strings.Contains(args, never) {
			add("forbidden argument%s", never)
		}
	}
	if !strings.Contains(b.Config.BootSource.BootArgs, "panic=1") {
		add("guest panic does not stop the VM")
	}
	if len(bad) > 0 {
		return fmt.Errorf("%w: %s", ErrUnsafe, strings.Join(bad, "; "))
	}
	return nil
}

// HostReady reports whether this host can run Firecracker: /dev/kvm must
// exist and be openable (bare metal, or a virtual instance with nested
// virtualization turned on).
func HostReady(kvm string) error {
	f, err := os.OpenFile(kvm, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("microvm: %s unavailable (%v): this host cannot run microVMs; use a .metal instance or turn on nested virtualization", kvm, err)
	}
	return f.Close()
}

// Result is what the guest's lab-init sends back.
type Result struct {
	Job      string          `json:"job"`
	ExitCode int             `json:"exit_code"`
	Verdicts json.RawMessage `json:"verdicts"`
	Log      string          `json:"log"`
}

// MaxResult bounds what the host will read from a guest.
const MaxResult = 4 << 20

var ErrResult = errors.New("microvm: bad result frame")

// ReadResult reads one frame: a 4-byte big-endian length, then that many
// bytes of JSON. The guest is untrusted: the length is checked before any
// allocation, the job id must match, and unknown fields are refused.
func ReadResult(r io.Reader, job string) (Result, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrResult, err)
	}
	if n == 0 || n > MaxResult {
		return Result{}, fmt.Errorf("%w: length %d", ErrResult, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrResult, err)
	}
	dec := json.NewDecoder(strings.NewReader(string(buf)))
	dec.DisallowUnknownFields()
	var res Result
	if err := dec.Decode(&res); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrResult, err)
	}
	if dec.More() {
		return Result{}, fmt.Errorf("%w: trailing data", ErrResult)
	}
	if res.Job != job {
		return Result{}, fmt.Errorf("%w: result for job %q on the socket of %q", ErrResult, res.Job, job)
	}
	return res, nil
}

// WriteResult is the guest side (used by lab-init and by tests).
func WriteResult(w io.Writer, res Result) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	if len(b) > MaxResult {
		return fmt.Errorf("%w: %d bytes", ErrResult, len(b))
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Advisory is a published Firecracker vulnerability that matters to a lab
// whose guests run untrusted software as root.
type Advisory struct {
	CVE      string
	Affected func(maj, min, patch int) bool
	Note     string
}

var Advisories = []Advisory{
	{"CVE-2026-1386", func(a, b, c int) bool { return a == 1 && (b < 13 || (b == 13 && c < 2) || (b == 14 && c < 1)) },
		"jailer follows a symlink and can overwrite a host file (fixed in 1.13.2 and 1.14.1)"},
	{"CVE-2026-5747", func(a, b, c int) bool { return a == 1 && ((b == 13) || (b == 14 && c < 4) || (b == 15 && c < 1)) },
		"virtio-pci out-of-bounds write from a root guest (fixed in 1.14.4 and 1.15.1)"},
}

var verRE = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)

// CheckVersion refuses a Firecracker release with a known advisory.
func CheckVersion(v string) error {
	m := verRE.FindStringSubmatch(v)
	if m == nil {
		return fmt.Errorf("microvm: version %q not of the form v1.2.3", v)
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	var hits []string
	for _, adv := range Advisories {
		if adv.Affected(a, b, c) {
			hits = append(hits, adv.CVE+": "+adv.Note)
		}
	}
	if len(hits) > 0 {
		return fmt.Errorf("%w: firecracker %s: %s", ErrUnsafe, v, strings.Join(hits, "; "))
	}
	return nil
}
