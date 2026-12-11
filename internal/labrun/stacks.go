package labrun

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/lab"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
)

// HAProxy and Apache hand the group list to OpenSSL as nginx does, so their
// runs have nginx's shape: the version of OpenSSL the server runs with is
// the server version, and the template applies only from OpenSSL 3.5.

var reRunningOn = regexp.MustCompile(`Running on OpenSSL version\s*:\s*(.+)`)

// HAProxyRun runs the HAProxy template on a haproxy binary.
func HAProxyRun(ctx context.Context, o Options, bin string) (labruns.Run, error) {
	out, err := exec.Command(bin, "-vv").CombinedOutput()
	if err != nil {
		return labruns.Run{}, fmt.Errorf("haproxy -vv: %v", err)
	}
	m := reRunningOn.FindStringSubmatch(string(out))
	if m == nil {
		return labruns.Run{}, fmt.Errorf("haproxy -vv names no OpenSSL it runs on")
	}
	raw := strings.TrimSpace(m[1])
	return listRun(ctx, o, stack{client: "haproxy", file: "haproxy.cfg", raw: raw, ssl: kex.ParseOpenSSL(raw),
		src: func(list string) string {
			return "frontend web\n  bind :443 ssl crt /etc/haproxy/site.pem curves " + list + "\n"
		},
		collect: kex.HAProxy,
		check:   func(p *lab.PKI, list string) (bool, string) { return lab.HAProxyCheck(bin, p, list) },
		launch: func(ctx context.Context, p *lab.PKI, list string) (string, func(), error) {
			return lab.HAProxy(ctx, bin, p, list)
		}})
}

// ApacheRun runs the Apache template on an apache2 binary. mod_ssl uses
// the system's libssl, whose version `openssl version` reports.
func ApacheRun(ctx context.Context, o Options, bin string) (labruns.Run, error) {
	if o.OpenSSL == "" {
		return labruns.Run{}, fmt.Errorf("the Apache template needs the openssl command, to tell which OpenSSL mod_ssl loads")
	}
	out, err := exec.Command(o.OpenSSL, "version").Output()
	if err != nil {
		return labruns.Run{}, fmt.Errorf("openssl version: %v", err)
	}
	raw := strings.TrimSpace(string(out))
	return listRun(ctx, o, stack{client: "apache", file: "ssl.conf", raw: raw, ssl: kex.ParseOpenSSL(raw),
		src: func(list string) string {
			return "<VirtualHost *:443>\n  SSLEngine on\n  SSLOpenSSLConfCmd Groups " + list + "\n</VirtualHost>\n"
		},
		collect: kex.Apache,
		launch: func(ctx context.Context, p *lab.PKI, list string) (string, func(), error) {
			return lab.Apache(ctx, bin, p, list)
		}})
}

type stack struct {
	client, file, raw string
	ssl               kex.OpenSSLVersion
	src               func(list string) string
	collect           func(rel, src string, ssl kex.OpenSSLVersion) []kex.Finding
	check             func(p *lab.PKI, list string) (bool, string) // nil: starting the server is the check
	launch            func(ctx context.Context, p *lab.PKI, list string) (string, func(), error)
}

func listRun(ctx context.Context, o Options, s stack) (labruns.Run, error) {
	started := o.now()
	if !s.ssl.AtLeast(3, 5) {
		return labruns.Run{}, fmt.Errorf("%s runs with OpenSSL %s: the template needs 3.5 or later, so there is nothing to run", s.client, s.ssl)
	}
	dir := filepath.Join(o.Dir, s.client)
	repo := filepath.Join(dir, "repo")
	os.MkdirAll(repo, 0o755)
	baseline := "X25519:P-256"
	src := s.src(baseline)
	os.WriteFile(filepath.Join(repo, s.file), []byte(src), 0o644)
	fs := s.collect(s.file, src, s.ssl)
	if len(fs) != 1 || fs[0].Status != kex.Change {
		return labruns.Run{}, fmt.Errorf("%s: collector did not plan a change: %+v", s.client, fs)
	}
	if _, err := kex.ListEdit(repo, fs[0]); err != nil {
		return labruns.Run{}, err
	}
	candidate := fs[0].Target
	p, err := lab.NewPKI(dir, serverName)
	if err != nil {
		return labruns.Run{}, err
	}
	if s.check != nil {
		for _, c := range []string{baseline, candidate} {
			if ok, msg := s.check(p, c); !ok {
				return labruns.Run{}, fmt.Errorf("%s configuration check with %q: %s", s.client, c, msg)
			}
		}
	}
	roles := map[string]string{}
	var stops []func()
	defer func() {
		for _, stop := range stops {
			stop()
		}
	}()
	for _, r := range []struct{ role, list string }{{"baseline", baseline}, {"candidate", candidate}, {"rollback", baseline}} {
		addr, stop, err := s.launch(ctx, p, r.list)
		if err != nil {
			return labruns.Run{}, fmt.Errorf("%s %s: %w", s.client, r.role, err)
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
	server := fmt.Sprintf("openssl %d.%d", s.ssl.Major, s.ssl.Minor)
	template := "kex/" + s.client + "@1"
	o.logf("%s on %s: baseline %s; candidate %s", template, server, baseline, candidate)
	run := newRun(o, template, server, s.raw, fs[0].Subject+" "+baseline, fs[0].Subject+" "+candidate, started)
	addPeers(&run, m, versions)
	run.Properties = properties(withV4(lab.Check(m, Budget, nil), v4))
	run.Finished = o.now()
	run.Seal()
	return run, nil
}
