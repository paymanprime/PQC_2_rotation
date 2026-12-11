package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"syscall"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/hostkey"
	"github.com/paymanprime/rotation_pqc/internal/logtap"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// Job is one unit of work from the control plane.
type Job struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`             // probe, nginx-access, nginx-error, sshd-log, sshd-auth
	Target    string  `json:"target,omitempty"` // host:port for probes
	Path      string  `json:"path,omitempty"`   // log file
	Format    string  `json:"format,omitempty"` // nginx log_format
	MaxBytes  int64   `json:"max_bytes,omitempty"`
	ServerSNI string  `json:"sni,omitempty"`
	Runner    string  `json:"runner,omitempty"` // only this runner may take the job: a log is on one host
	Cursor    *Cursor `json:"cursor,omitempty"` // read from here; nil reads the file's tail
}

// Cursor is a position in a log file, so that each canary window reads
// only the lines written since the last one. Offset -1 asks only for the
// current end, to start from.
type Cursor struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// ClientSeen is one SSH client identity in a server's log: the user and
// the key's fingerprint (or source address), with when it was first and
// last seen in the lines read. No log line leaves the runner.
type ClientSeen struct {
	ID       string    `json:"id"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Sessions int       `json:"sessions"`
}

type Result struct {
	JobID   string          `json:"job_id"`
	Refused string          `json:"refused,omitempty"` // the allow-list said no; nothing ran
	Error   string          `json:"error,omitempty"`
	Probes  []probe.Result  `json:"probes,omitempty"`
	Tally   *logtap.Tally   `json:"tally,omitempty"`
	Clients []ClientSeen    `json:"clients,omitempty"`
	Cursor  *Cursor         `json:"cursor,omitempty"`  // where the next read starts
	Rotated bool            `json:"rotated,omitempty"` // the file was replaced since the cursor: read from its start
	Raw     json.RawMessage `json:"-"`
}

// Runner is the customer-side agent.
type Runner struct {
	Control string // https://runner.example.com
	Allow   Allow
	TLS     *tls.Config // client certificate after enrolment; TLS 1.3, hybrid preferred
	Resolve func(string) ([]netip.Addr, error)
	Dialer  probe.Dialer
	Wait    int // long-poll seconds; 25 by default, under the load balancer's idle timeout
	http    *http.Client
}

// ChannelTLS is the configuration both ends use: TLS 1.3 only, the hybrid
// group first. The runner's key is ML-DSA-65; the endpoint's certificate
// and the CA are whatever the control plane runs with (ML-DSA-65 in
// production, from KMS).
func ChannelTLS(roots *x509.CertPool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}

// Enrol creates the runner's key, sends a certificate request with the
// one-time token, and keeps the certificate. The private key never leaves.
func Enrol(ctx context.Context, control, token string, roots *x509.CertPool) (*tls.Config, error) {
	return request(ctx, control+"/runner/v1/enrol", token, ChannelTLS(roots))
}

// Renew replaces the runner's key and certificate, authenticating with the
// current certificate. cmd/runner calls it when a third of the lifetime is
// left.
func Renew(ctx context.Context, control string, current *tls.Config) (*tls.Config, error) {
	return request(ctx, control+"/runner/v1/renew", "", current)
}

// NeedsRenewal reports whether less than a third of the certificate's
// lifetime remains.
func NeedsRenewal(cfg *tls.Config, now time.Time) bool {
	l := cfg.Certificates[0].Leaf
	if l == nil {
		return true
	}
	return l.NotAfter.Sub(now) < l.NotAfter.Sub(l.NotBefore)/3
}

// KeyType is the runner's key: ML-DSA-65, the post-quantum signature of
// FIPS 204, which crypto/x509 and crypto/tls support from Go 1.27.
var KeyType = mldsa.MLDSA65()

func request(ctx context.Context, url, token string, cfg *tls.Config) (*tls.Config, error) {
	key, err := mldsa.GenerateKey(KeyType)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "autopilot-runner"}}, key)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 30 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %d %s", url, resp.StatusCode, bytes.TrimSpace(body))
	}
	blk, _ := pem.Decode(body)
	if blk == nil {
		return nil, errors.New("no certificate in the response")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	out := cfg.Clone()
	out.Certificates = []tls.Certificate{{Certificate: [][]byte{blk.Bytes}, PrivateKey: key, Leaf: leaf}}
	return out, nil
}

// SayHello tells the control plane which version this is and what its
// allow-list permits, so that the board can show it and the platform asks
// only for jobs it may run. The list is still enforced here, on every job.
func (r *Runner) SayHello(ctx context.Context, version string) error {
	b, _ := json.Marshal(Hello{Version: version, Allow: r.Allow})
	req, _ := http.NewRequestWithContext(ctx, "POST", r.Control+"/runner/v1/hello", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client().Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("hello: %d", resp.StatusCode)
	}
	return nil
}

// SetTLS switches to a renewed certificate for the next request.
func (r *Runner) SetTLS(cfg *tls.Config) {
	r.TLS, r.http = cfg, nil
}

func (r *Runner) client() *http.Client {
	if r.http == nil {
		r.http = &http.Client{Transport: &http.Transport{TLSClientConfig: r.TLS, ForceAttemptHTTP2: true}, Timeout: 60 * time.Second}
	}
	return r.http
}

// Once polls for one job, runs it and posts the result. It returns false
// when no job was waiting.
func (r *Runner) Once(ctx context.Context) (bool, error) {
	wait := r.Wait
	if wait == 0 {
		wait = 25
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/runner/v1/jobs?wait=%d", r.Control, wait), nil)
	resp, err := r.client().Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return false, nil
	}
	if resp.StatusCode != 200 {
		return false, fmt.Errorf("poll: %d", resp.StatusCode)
	}
	var j Job
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&j); err != nil {
		return false, err
	}
	res := r.Run(ctx, j)
	b, _ := json.Marshal(res)
	post, _ := http.NewRequestWithContext(ctx, "POST", r.Control+"/runner/v1/results/"+j.ID, bytes.NewReader(b))
	pr, err := r.client().Do(post)
	if err != nil {
		return true, err
	}
	pr.Body.Close()
	return true, nil
}

// Run executes one job after the allow-list check.
func (r *Runner) Run(ctx context.Context, j Job) Result {
	res := Result{JobID: j.ID}
	switch j.Kind {
	case "probe":
		addrs, err := r.Allow.PermitProbe(j.Target, r.Resolve)
		if err != nil {
			res.Refused = err.Error()
			return res
		}
		host, _, _ := net.SplitHostPort(j.Target)
		if j.ServerSNI != "" {
			host = j.ServerSNI
		}
		for _, a := range addrs {
			for _, o := range probe.DefaultOffers[:2] {
				pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				res.Probes = append(res.Probes, probe.Probe(pctx, r.Dialer, host, a, o))
				cancel()
			}
		}
	case "nginx-access", "nginx-error", "sshd-log", "sshd-auth":
		if err := r.Allow.PermitLog(j.Path); err != nil {
			res.Refused = err.Error()
			return res
		}
		lines, cur, rotated, err := readFrom(j.Path, j.Cursor, j.MaxBytes)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.Cursor, res.Rotated = cur, rotated
		if j.Cursor != nil && j.Cursor.Offset < 0 {
			return res // a mark: the position only
		}
		if j.Kind == "sshd-auth" {
			res.Clients = clients(lines, time.Now())
			return res
		}
		t := logtap.NewTally()
		switch j.Kind {
		case "nginx-access":
			f, err := logtap.CompileFormat(j.Format)
			if err != nil {
				res.Error = err.Error()
				return res
			}
			if t, err = logtap.NginxAccess(f, lines, logtap.DefaultClassifier); err != nil {
				res.Error = err.Error()
				return res
			}
		case "nginx-error":
			logtap.NginxErrors(lines, t)
		case "sshd-log":
			logtap.SSHD(lines, t)
		}
		res.Tally = t
	default:
		res.Refused = "unknown job kind " + j.Kind
	}
	return res
}

// clients aggregates the authenticated sessions in sshd's log lines by
// client identity.
func clients(lines []string, now time.Time) []ClientSeen {
	by := map[string]*ClientSeen{}
	for _, a := range hostkey.ParseAccepted(lines, now.Year(), now) {
		c := by[a.ClientID()]
		if c == nil {
			c = &ClientSeen{ID: a.ClientID(), First: a.Time, Last: a.Time}
			by[a.ClientID()] = c
		}
		c.Sessions++
		if a.Time.Before(c.First) {
			c.First = a.Time
		}
		if a.Time.After(c.Last) {
			c.Last = a.Time
		}
	}
	out := make([]ClientSeen, 0, len(by))
	for _, c := range by {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// readFrom reads whole lines from a cursor to the end of the file, at most
// max bytes (the newest when there are more). With no cursor it reads the
// tail. A file replaced since the cursor (another inode, or shorter than
// the offset: log rotation) is read from its start. It returns the cursor
// for the next read.
func readFrom(path string, from *Cursor, max int64) ([]string, *Cursor, bool, error) {
	if max <= 0 {
		max = 64 << 20
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, nil, false, fmt.Errorf("%s: not a regular file", path)
	}
	var ino uint64
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		ino = sys.Ino
	}
	size := st.Size()
	if from != nil && from.Offset < 0 {
		return nil, &Cursor{Inode: ino, Offset: size}, false, nil
	}
	start, rotated := max64(0, size-max), false
	partial := start > 0
	if from != nil {
		if from.Inode == ino && from.Offset <= size {
			start, partial = from.Offset, false
			if size-start > max {
				start, partial = size-max, true
			}
		} else {
			rotated, start, partial = true, max64(0, size-max), size > max
		}
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, nil, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, size-start))
	if err != nil {
		return nil, nil, false, err
	}
	// Only whole lines: a line still being written is read next time.
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
		data = data[:i+1]
	} else {
		data = nil
	}
	next := &Cursor{Inode: ino, Offset: start + int64(len(data))}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if partial { // the first line may be cut
			partial = false
			continue
		}
		lines = append(lines, sc.Text())
	}
	return lines, next, rotated, sc.Err()
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// readTail reads at most max bytes from the end of a file, whole lines
// only. The last path element must not be a symbolic link: an allowed
// directory may be writable by the service whose logs it holds, and a link
// planted there must not lead the runner to another file.
func readTail(path string, max int64) ([]string, error) {
	lines, _, _, err := readFrom(path, nil, max)
	return lines, err
}
