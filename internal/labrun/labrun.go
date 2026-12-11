// Package labrun runs key-exchange templates in the lab and records the
// result as lab runs (internal/labruns). For each template it makes the
// baseline server, applies the template's own edit to get the candidate,
// rolls the edit back to get the rollback server, connects every peer to
// all three through the recorder, and checks V2, V3, V5, V6 and V8; then
// it runs every peer through the downgrade intermediary in front of the
// candidate (V4).
//
// What it can run depends on the machine: the Go templates need the go
// command, the sshd template needs OpenSSH and root. The nginx template
// needs nginx built with OpenSSL 3.5 or later, and the load-balancer
// template needs the policy twin in the lab VPC; neither is run here
// unless those are present.
package labrun

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/lab"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// Tool is the runner's version, recorded in every run.
const Tool = "labrun/1"

// Budget for V6: no new HelloRetryRequest for a peer that sent a hybrid
// share, and a server first flight within ten 1,460-byte segments.
var Budget = lab.Budget{HelloRetryMax: 0, ServerFirstFlightMax: 14600}

// Options say where the tools are and how to label the runs.
type Options struct {
	Dir     string // scratch directory
	Go      string // go command; empty skips the Go templates
	OpenSSL string // openssl command for s_client peers; empty leaves them out
	SSH     string // ssh, sshd and ssh-keygen; empty skips the sshd template
	SSHD    string
	Keygen  string
	Where   string // "sandbox" or "lab"
	Now     func() time.Time
	Log     func(format string, args ...any)
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

func (o Options) logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(format, args...)
	}
}

const serverName = "lab.example.test"

func slug(s string) string {
	return strings.Trim(regexp.MustCompile(`[^a-z0-9.]+`).ReplaceAllString(strings.ToLower(s), "-"), "-")
}

func newRun(o Options, template, server, raw, baseline, candidate string, started time.Time) labruns.Run {
	return labruns.Run{Schema: labruns.Schema, Template: template, Server: server, ServerRaw: raw, Where: o.Where, Tool: Tool,
		Started: started, Baseline: baseline, Candidate: candidate,
		ID: started.Format("2006-01-02") + "." + slug(strings.TrimPrefix(template, "kex/")) + "." + slug(server) + "." + o.Where}
}

func properties(ps []lab.Property) []labruns.Property {
	var out []labruns.Property
	for _, p := range ps {
		out = append(out, labruns.Property{Name: p.ID[:2], Pass: p.Pass, Detail: p.ID[3:] + ": " + p.Detail, Failures: p.Failures})
	}
	return out
}

func tlsSummary(o lab.Outcome) string {
	if !o.Result.OK {
		e := o.Result.Error
		if len(e) > 120 {
			e = e[:120]
		}
		return "refused: " + e
	}
	s := o.Result.Version + " " + probe.GroupName(o.Wire.Group)
	if o.Wire.HRR {
		s += " after HelloRetryRequest"
	}
	return s
}

// tlsPeers are the TLS clients of a run: crypto/tls from this program's
// toolchain with several offers (the pre-1.24 offer is what Go 1.22 and
// 1.23 clients send), and OpenSSL's s_client when one is given.
func tlsPeers(o Options, p *lab.PKI) ([]lab.Peer, map[string]string) {
	gov := runtime.Version()
	ps := []lab.Peer{
		lab.GoPeer{Label: gov + " default groups", Roots: p.Roots},
		lab.GoPeer{Label: gov + " pre-1.24 default groups", Roots: p.Roots, Curves: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}},
		lab.GoPeer{Label: gov + " X25519 only", Roots: p.Roots, Curves: []tls.CurveID{tls.X25519}},
		lab.GoPeer{Label: gov + " P-256 only", Roots: p.Roots, Curves: []tls.CurveID{tls.CurveP256}},
		lab.GoPeer{Label: gov + " X25519MLKEM768 only", Roots: p.Roots, Curves: []tls.CurveID{tls.X25519MLKEM768}},
	}
	versions := map[string]string{}
	for _, x := range ps {
		versions[x.Name()] = gov
	}
	if o.OpenSSL != "" {
		out, _ := exec.Command(o.OpenSSL, "version").Output()
		v := strings.TrimSpace(string(out))
		for _, x := range []lab.OpenSSLPeer{
			{Label: "openssl s_client default groups", Bin: o.OpenSSL, CAFile: p.CAFile},
			{Label: "openssl s_client P-256", Bin: o.OpenSSL, CAFile: p.CAFile, Groups: "P-256"},
		} {
			ps = append(ps, x)
			versions[x.Label] = v
		}
	}
	return ps, versions
}

// goCase is one Go template on one fixture.
type goCase struct {
	template string
	base     lab.GoProgram
	edit     func(dir string, tc kex.Toolchain) (lab.GoProgram, error)
	baseDesc string
}

func goVersion(goBin string) (string, [2]int, error) {
	out, err := exec.Command(goBin, "env", "GOVERSION").Output()
	if err != nil {
		return "", [2]int{}, err
	}
	raw := strings.TrimSpace(string(out))
	return raw, kex.ParseGoVersion(raw), nil
}

// withCurves gives the server source an explicit curve list.
func withCurves(list string) string {
	return strings.Replace(lab.GoServerSource, "cfg := &tls.Config{Certificates: []tls.Certificate{cert}}",
		"cfg := &tls.Config{Certificates: []tls.Certificate{cert},\n\t\tCurvePreferences: []tls.CurveID{"+list+"}}", 1)
}

func goCases(v [2]int) []goCase {
	mod := fmt.Sprintf("module labserver\n\ngo %d.%d\n", v[0], v[1])
	write := func(dir, name, s string) string {
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644)
		return s
	}
	return []goCase{
		{template: "kex/go-source@1", baseDesc: "CurvePreferences: tls.X25519, tls.CurveP256",
			base: lab.GoProgram{GoMod: mod, Main: withCurves("tls.X25519, tls.CurveP256")},
			edit: func(dir string, tc kex.Toolchain) (lab.GoProgram, error) {
				src := write(dir, "main.go", withCurves("tls.X25519, tls.CurveP256"))
				fs := kex.GoSource("main.go", src, tc)
				if len(fs) != 1 || fs[0].Status != kex.Change {
					return lab.GoProgram{}, fmt.Errorf("go-source: collector did not plan a change: %+v", fs)
				}
				e, err := kex.GoSourceEdit(dir, fs[0])
				return lab.GoProgram{GoMod: mod, Main: e.After}, err
			}},
		{template: "kex/go-godebug@1", baseDesc: "//go:debug tlsmlkem=0 in the main package",
			base: lab.GoProgram{GoMod: mod, Main: "//go:debug tlsmlkem=0\n\n" + lab.GoServerSource},
			edit: func(dir string, tc kex.Toolchain) (lab.GoProgram, error) {
				src := write(dir, "main.go", "//go:debug tlsmlkem=0\n\n"+lab.GoServerSource)
				fs := kex.GoSource("main.go", src, tc)
				if len(fs) != 1 || fs[0].Client != "go-godebug" {
					return lab.GoProgram{}, fmt.Errorf("go-godebug: collector did not plan a change: %+v", fs)
				}
				e, err := kex.GoSourceEdit(dir, fs[0])
				return lab.GoProgram{GoMod: mod, Main: e.After}, err
			}},
		{template: "kex/go-mod@1", baseDesc: "go.mod says go 1.22",
			base: lab.GoProgram{GoMod: "module labserver\n\ngo 1.22\n", Main: lab.GoServerSource},
			edit: func(dir string, tc kex.Toolchain) (lab.GoProgram, error) {
				src := write(dir, "go.mod", "module labserver\n\ngo 1.22\n")
				fs := kex.GoModule("go.mod", src, tc)
				if len(fs) != 1 || fs[0].Status != kex.Change {
					return lab.GoProgram{}, fmt.Errorf("go-mod: collector did not plan a change: %+v", fs)
				}
				e, err := kex.GoModuleEdit(dir, fs[0])
				return lab.GoProgram{GoMod: e.After, Main: lab.GoServerSource}, err
			}},
		{template: "kex/go-env@1", baseDesc: "Dockerfile: ENV GODEBUG=tlsmlkem=0",
			base: lab.GoProgram{GoMod: mod, Main: lab.GoServerSource, Env: []string{"GODEBUG=tlsmlkem=0"}},
			edit: func(dir string, tc kex.Toolchain) (lab.GoProgram, error) {
				src := write(dir, "Dockerfile", fmt.Sprintf("FROM golang:%d.%d\nENV GODEBUG=tlsmlkem=0\n", v[0], v[1]))
				fs := kex.GoEnv("Dockerfile", src)
				if len(fs) != 1 {
					return lab.GoProgram{}, fmt.Errorf("go-env: collector did not plan a change: %+v", fs)
				}
				e, err := kex.GoEnvEdit(dir, fs[0])
				if err != nil {
					return lab.GoProgram{}, err
				}
				// The edited ENV line is the process environment.
				var env []string
				for _, l := range strings.Split(e.After, "\n") {
					if v, ok := strings.CutPrefix(l, "ENV "); ok {
						env = append(env, strings.TrimSpace(v))
					}
				}
				return lab.GoProgram{GoMod: mod, Main: lab.GoServerSource, Env: env}, nil
			}},
	}
}

func describe(p lab.GoProgram) string {
	var parts []string
	if m := regexp.MustCompile(`(?m)^go \d+\.\d+$`).FindString(p.GoMod); m != "" {
		parts = append(parts, "go.mod: "+m)
	}
	if m := regexp.MustCompile(`(?m)^godebug .*$`).FindString(p.GoMod); m != "" {
		parts = append(parts, "go.mod: "+m)
	}
	if m := regexp.MustCompile(`(?m)^//go:debug .*$`).FindString(p.Main); m != "" {
		parts = append(parts, m)
	}
	if m := regexp.MustCompile(`CurvePreferences: \[\]tls.CurveID\{[^}]*\}`).FindString(p.Main); m != "" {
		parts = append(parts, m)
	}
	for _, e := range p.Env {
		parts = append(parts, "env "+e)
	}
	if len(parts) == 0 {
		return "defaults"
	}
	return strings.Join(parts, "; ")
}

// GoRuns runs the four Go templates on the local toolchain.
func GoRuns(ctx context.Context, o Options) ([]labruns.Run, error) {
	raw, v, err := goVersion(o.Go)
	if err != nil {
		return nil, fmt.Errorf("go env GOVERSION: %w", err)
	}
	tc := kex.Toolchain{Version: v, Exact: true}
	server := tc.String()
	p, err := lab.NewPKI(filepath.Join(o.Dir), serverName)
	if err != nil {
		return nil, err
	}
	peers, versions := tlsPeers(o, p)
	var runs []labruns.Run
	for i, c := range goCases(v) {
		started := o.now()
		dir := filepath.Join(o.Dir, fmt.Sprintf("go-%d", i))
		cand, err := c.edit(filepath.Join(dir, "repo"), tc)
		if err != nil {
			return nil, err
		}
		o.logf("%s on %s: baseline %s; candidate %s", c.template, server, describe(c.base), describe(cand))
		roles := map[string]string{}
		var stops []func()
		for _, r := range []struct {
			role string
			prog lab.GoProgram
		}{{"baseline", c.base}, {"candidate", cand}, {"rollback", c.base}} {
			bin, err := lab.BuildGo(ctx, o.Go, filepath.Join(dir, r.role), r.prog)
			if err != nil {
				return nil, err
			}
			addr, stop, err := lab.RunGo(ctx, bin, p, r.prog.Env)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", c.template, r.role, err)
			}
			roles[r.role] = addr
			stops = append(stops, stop)
		}
		m, err := lab.Run(ctx, roles, serverName, peers)
		var v4 lab.Property
		if err == nil {
			_, v4 = lab.V4TLS(ctx, roles["candidate"], serverName, peers)
		}
		for _, s := range stops {
			s()
		}
		if err != nil {
			return nil, err
		}
		run := newRun(o, c.template, server, raw+" "+runtime.GOOS+"/"+runtime.GOARCH, describe(c.base), describe(cand), started)
		addPeers(&run, m, versions)
		run.Properties = properties(withV4(lab.Check(m, Budget, nil), v4))
		run.Finished = o.now()
		run.Seal()
		runs = append(runs, run)
	}
	return runs, nil
}

// SSHDRun runs the sshd template on the local OpenSSH server.
func SSHDRun(ctx context.Context, o Options) (labruns.Run, error) {
	started := o.now()
	dir := filepath.Join(o.Dir, "sshd")
	os.MkdirAll(dir, 0o755)
	os.Chmod(dir, 0o755)
	baseline := "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256"
	base, stop, err := lab.SSHD(ctx, o.SSHD, o.Keygen, dir, baseline)
	if err != nil {
		return labruns.Run{}, err
	}
	info, err := lab.ReadSSHKexinit(ctx, base)
	stop()
	if err != nil {
		return labruns.Run{}, err
	}
	version := kex.ParseSSHBanner(info.Banner)
	if !version.Known {
		return labruns.Run{}, fmt.Errorf("banner %q names no OpenSSH version", info.Banner)
	}
	// The template's own edit, on a repository holding the baseline.
	repo := filepath.Join(dir, "repo")
	os.MkdirAll(repo, 0o755)
	os.WriteFile(filepath.Join(repo, "sshd_config"), []byte(baseline+"\n"), 0o644)
	fs := kex.SSHD(repo, version)
	if len(fs) != 1 || fs[0].Status != kex.Change {
		return labruns.Run{}, fmt.Errorf("sshd: collector did not plan a change: %+v", fs)
	}
	e, err := kex.SSHDEdit(repo, fs[0])
	if err != nil {
		return labruns.Run{}, err
	}
	var candidate string
	for _, l := range strings.Split(e.After, "\n") {
		if strings.HasPrefix(l, "KexAlgorithms ") {
			candidate = l
		}
	}
	server := fmt.Sprintf("openssh %d.%d", version.Major, version.Minor)
	roles := map[string]string{}
	var stops []func()
	for _, r := range []struct{ role, conf string }{{"baseline", baseline}, {"candidate", candidate}, {"rollback", baseline}} {
		addr, stop, err := lab.SSHD(ctx, o.SSHD, o.Keygen, dir, r.conf)
		if err != nil {
			return labruns.Run{}, fmt.Errorf("sshd %s: %w", r.role, err)
		}
		roles[r.role] = addr
		stops = append(stops, stop)
	}
	defer func() {
		for _, s := range stops {
			s()
		}
	}()
	out, _ := exec.Command(o.SSH, "-V").CombinedOutput()
	clientVersion := strings.TrimSpace(string(out))
	peers := []lab.SSHPeer{
		{Label: "ssh default", Bin: o.SSH},
		{Label: "ssh curve25519-sha256 only", Bin: o.SSH, Kex: "curve25519-sha256"},
		{Label: "ssh ecdh-sha2-nistp256 only", Bin: o.SSH, Kex: "ecdh-sha2-nistp256"},
		{Label: "ssh sntrup761x25519-sha512@openssh.com only", Bin: o.SSH, Kex: "sntrup761x25519-sha512@openssh.com"},
	}
	m, err := lab.RunSSH(ctx, roles, peers)
	if err != nil {
		return labruns.Run{}, err
	}
	_, v4 := lab.V4SSH(ctx, roles["candidate"], peers)
	o.logf("%s on %s: baseline %s; candidate %s", "kex/sshd@1", server, baseline, candidate)
	run := newRun(o, "kex/sshd@1", server, info.Banner, baseline, candidate, started)
	sum := func(x lab.SSHOutcome) string {
		if !x.Result.OK {
			return "refused: " + x.Result.Err
		}
		return x.Result.Kex + ", " + strconv.Itoa(x.Wire.ServerKexBytes) + " server bytes before encryption"
	}
	for i, b := range m["baseline"] {
		run.Peers = append(run.Peers, labruns.Peer{Name: b.Peer, Version: clientVersion, Baseline: sum(b),
			Candidate: sum(m["candidate"][i]), Rollback: sum(m["rollback"][i])})
	}
	run.Properties = properties(withV4(lab.CheckSSH(m, Budget.ServerFirstFlightMax, nil), v4))
	run.Finished = o.now()
	run.Seal()
	return run, nil
}

// NginxRun runs the nginx template on an nginx binary: the OpenSSL it runs
// with (from nginx -V) is the server version. The template applies only on
// OpenSSL 3.5 or later; on an older one there is nothing to run, and the
// run says so by failing.
func NginxRun(ctx context.Context, o Options, nginx string) (labruns.Run, error) {
	started := o.now()
	out, err := exec.Command(nginx, "-V").CombinedOutput()
	if err != nil {
		return labruns.Run{}, fmt.Errorf("nginx -V: %v", err)
	}
	ssl := kex.ParseNginxV(string(out))
	if !ssl.AtLeast(3, 5) {
		return labruns.Run{}, fmt.Errorf("nginx runs with OpenSSL %s: the template needs 3.5 or later, so there is nothing to run", ssl)
	}
	dir := filepath.Join(o.Dir, "nginx")
	repo := filepath.Join(dir, "repo")
	os.MkdirAll(repo, 0o755)
	baseline := "X25519:prime256v1"
	os.WriteFile(filepath.Join(repo, "nginx.conf"), []byte("http {\n    server {\n        listen 443 ssl;\n        server_name lab.example.test;\n        ssl_ecdh_curve "+baseline+";\n    }\n}\n"), 0o644)
	fs, _, err := kex.Nginx(repo, ssl)
	if err != nil || len(fs) != 1 || fs[0].Status != kex.Change {
		return labruns.Run{}, fmt.Errorf("nginx: collector did not plan a change: %+v %v", fs, err)
	}
	candidate := fs[0].Target
	p, err := lab.NewPKI(dir, serverName)
	if err != nil {
		return labruns.Run{}, err
	}
	for _, c := range []string{baseline, candidate} {
		if ok, msg := lab.NginxTest(nginx, p, c); !ok {
			return labruns.Run{}, fmt.Errorf("nginx -t with %q: %s", c, msg)
		}
	}
	roles := map[string]string{}
	var stops []func()
	defer func() {
		for _, s := range stops {
			s()
		}
	}()
	for _, r := range []struct{ role, curves string }{{"baseline", baseline}, {"candidate", candidate}, {"rollback", baseline}} {
		addr, stop, err := lab.Nginx(ctx, nginx, p, r.curves)
		if err != nil {
			return labruns.Run{}, fmt.Errorf("nginx %s: %w", r.role, err)
		}
		roles[r.role] = addr
		stops = append(stops, stop)
	}
	peers, versions := tlsPeers(o, p)
	m, err := lab.Run(ctx, roles, serverName, peers)
	if err != nil {
		return labruns.Run{}, err
	}
	_, v4 := lab.V4TLS(ctx, roles["candidate"], serverName, peers)
	server := fmt.Sprintf("openssl %d.%d", ssl.Major, ssl.Minor)
	o.logf("kex/nginx@1 on %s: baseline %s; candidate %s", server, baseline, candidate)
	run := newRun(o, "kex/nginx@1", server, strings.TrimSpace(lastLines(string(out), 2)), "ssl_ecdh_curve "+baseline, "ssl_ecdh_curve "+candidate, started)
	addPeers(&run, m, versions)
	run.Properties = properties(withV4(lab.Check(m, Budget, nil), v4))
	run.Finished = o.now()
	run.Seal()
	return run, nil
}

// ELBRuns measures each policy pair of the load-balancer template on the
// policy twin: the listener of the current policy is the baseline and the
// rollback, the listener of its post-quantum twin the candidate. listeners
// maps policy names to host:port (terraform output twin_listeners);
// serverName is the twin's certificate name, and roots verify it.
func ELBRuns(ctx context.Context, o Options, listeners map[string]string, twinName string, p *lab.PKI) ([]labruns.Run, error) {
	peers, versions := tlsPeers(o, p)
	var runs []labruns.Run
	pairs := kex.ELBPairs()
	var from []string
	for k := range pairs {
		from = append(from, k)
	}
	slices.Sort(from)
	for _, cur := range from {
		pq := pairs[cur]
		b, c := listeners[cur], listeners[pq]
		if b == "" || c == "" {
			return nil, fmt.Errorf("the twin has no listener for %s or %s", cur, pq)
		}
		started := o.now()
		m, err := lab.Run(ctx, map[string]string{"baseline": b, "candidate": c, "rollback": b}, twinName, peers)
		if err != nil {
			return nil, err
		}
		_, v4 := lab.V4TLS(ctx, c, twinName, peers)
		server := "elb " + cur + " -> " + pq
		run := newRun(o, "kex/elb-terraform@1", server, "Application Load Balancer policy twin", cur, pq, started)
		addPeers(&run, m, versions)
		run.Properties = properties(withV4(lab.Check(m, Budget, nil), v4))
		run.Finished = o.now()
		run.Seal()
		runs = append(runs, run)
	}
	return runs, nil
}

// withV4 adds V4 to the matrix properties, in order of their names.
func withV4(ps []lab.Property, v4 lab.Property) []lab.Property {
	out := append(append([]lab.Property(nil), ps...), v4)
	slices.SortStableFunc(out, func(a, b lab.Property) int { return strings.Compare(a.ID[:2], b.ID[:2]) })
	return out
}

func addPeers(run *labruns.Run, m lab.Matrix, versions map[string]string) {
	for i, b := range m["baseline"] {
		run.Peers = append(run.Peers, labruns.Peer{Name: b.Peer, Version: versions[b.Peer], Baseline: tlsSummary(b),
			Candidate: tlsSummary(m["candidate"][i]), Rollback: tlsSummary(m["rollback"][i])})
	}
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, "; ")
}

// Prune removes the run files in dir that the given runs supersede: same
// template, server version and place, finished earlier. The registry uses
// the latest run anyway; pruning keeps the embedded set to one run each.
// It returns the paths removed.
func Prune(dir string, runs []labruns.Run) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			return removed, err
		}
		var old labruns.Run
		if json.Unmarshal(b, &old) != nil || old.Schema != labruns.Schema {
			continue
		}
		for _, r := range runs {
			if r.ID != old.ID && r.Template == old.Template && r.Server == old.Server && r.Where == old.Where && old.Finished.Before(r.Finished) {
				if err := os.Remove(p); err != nil {
					return removed, err
				}
				removed = append(removed, p)
				break
			}
		}
	}
	return removed, nil
}

// Write stores runs as indented JSON files named by their identifiers.
func Write(dir string, runs []labruns.Run) ([]string, error) {
	var paths []string
	for _, r := range runs {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return nil, err
		}
		p := filepath.Join(dir, r.ID+".json")
		if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}
