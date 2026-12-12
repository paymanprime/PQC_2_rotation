package lab

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ML-DSA lab (S4.3). Go 1.24 has no ML-DSA, so the lab's post-quantum
// peers are other stacks: OpenSSL 4.0 through pyOpenSSL (server and
// client), and Node with its bundled OpenSSL 3.5. Certificates come from
// Python's cryptography package. The scripts are in testdata/pq; with Go
// 1.27 on the lab host, a Go ML-DSA peer joins them.

// PQDir is the directory holding the helper scripts.
func PQDir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "testdata", "pq")
}

// Hierarchy is one certificate hierarchy written by mkpki.py.
type Hierarchy struct {
	Name string   `json:"name"`
	Keys []string `json:"keys"`
	Root int      `json:"root"`
	Iss  int      `json:"issuer"`
	Leaf int      `json:"leaf"`
	Dir  string   `json:"-"`
}

// PQAvailable reports whether the Python side of the lab can run.
func PQAvailable() error {
	out, err := exec.Command("python3", "-I", "-c", "import OpenSSL; from cryptography.hazmat.primitives.asymmetric import mldsa").CombinedOutput()
	if err != nil {
		return fmt.Errorf("python3 with pyOpenSSL and ML-DSA: %v %s", err, out)
	}
	return nil
}

// MakePKI builds the hierarchies into dir.
func MakePKI(dir string) (map[string]Hierarchy, error) {
	out, err := exec.Command("python3", "-I", filepath.Join(PQDir(), "mkpki.py"), dir).Output()
	if err != nil {
		return nil, err
	}
	hs := map[string]Hierarchy{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		var h Hierarchy
		if err := json.Unmarshal([]byte(l), &h); err != nil {
			return nil, err
		}
		h.Dir = filepath.Join(dir, h.Name)
		hs[h.Name] = h
	}
	return hs, nil
}

// PQServer starts the OpenSSL 4.0 server with a chain file and key. The
// returned function stops it and returns what it wrote to stderr.
func PQServer(chain, key string) (string, func() string, error) {
	port := freePort()
	cmd := exec.Command("python3", "-I", filepath.Join(PQDir(), "server.py"), chain, key, strconv.Itoa(port))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		ready <- sc.Scan() && sc.Text() == "ready"
	}()
	select {
	case ok := <-ready:
		if !ok {
			cmd.Process.Kill()
			cmd.Wait()
			return "", nil, fmt.Errorf("server did not start: %s", stderr.String())
		}
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		cmd.Wait()
		return "", nil, fmt.Errorf("server start timed out")
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	return addr, func() string { cmd.Process.Kill(); cmd.Wait(); return stderr.String() }, nil
}

// ScriptPeer runs a helper client that prints "ok ..." or "fail ...".
// The trust bundle is a PEM file; the server name is svc.lab.test.
type ScriptPeer struct {
	Label  string
	Argv   []string // command and leading arguments; CA file and port are appended
	CAFile string
	Extra  []string // trailing arguments
}

func (p ScriptPeer) Name() string { return p.Label }

func (p ScriptPeer) Connect(ctx context.Context, addr, _ string) PeerResult {
	_, port, _ := net.SplitHostPort(addr)
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	args := append(append(append([]string{}, p.Argv[1:]...), p.CAFile, port), p.Extra...)
	out, err := exec.CommandContext(ctx, p.Argv[0], args...).CombinedOutput()
	var last string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.HasPrefix(l, "ok") || strings.HasPrefix(l, "fail") {
			last = l
		}
	}
	if v, ok := strings.CutPrefix(last, "ok"); ok {
		return PeerResult{OK: true, Version: strings.TrimSpace(v)}
	}
	if last == "" {
		last = fmt.Sprintf("%v: %s", err, lastLine(string(out)))
	}
	return PeerResult{Error: strings.TrimSpace(strings.TrimPrefix(last, "fail"))}
}

// Bundle concatenates PEM files into one trust bundle file.
func Bundle(path string, files ...string) error {
	var b []byte
	for _, f := range files {
		c, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		b = append(b, c...)
	}
	return os.WriteFile(path, b, 0o644)
}
