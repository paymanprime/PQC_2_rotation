package kex

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const repo = "testdata/repo"

func byRule(fs []Finding) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range fs {
		out[f.Subject] = f
	}
	return out
}

func TestNginxV(t *testing.T) {
	v := ParseNginxV("nginx version: nginx/1.27.3\nbuilt with OpenSSL 3.5.0 8 Apr 2025\nrunning with OpenSSL 3.0.13 30 Jan 2024\n")
	if v.String() != "3.0.13" || v.AtLeast(3, 5) {
		t.Fatalf("running-with must win: %v", v)
	}
	if v := ParseNginxV("built with OpenSSL 3.5.4 30 Sep 2025\n"); !v.AtLeast(3, 5) {
		t.Fatal(v)
	}
}

func TestNginx(t *testing.T) {
	fs, problems, err := Nginx(repo, OpenSSLVersion{3, 5, 4, true})
	if err != nil || len(problems) > 0 {
		t.Fatal(err, problems)
	}
	got := byRule(fs)
	want := map[string][3]string{
		"http ssl_ecdh_curve":                           {"tls.groups.explicit-no-hybrid", "change", "?X25519MLKEM768/X25519:prime256v1:secp384r1"},
		"http > server api.example.com ssl_ecdh_curve":  {"tls.groups.single-tier", "change", "?X25519MLKEM768/X25519"},
		"http > server gov.example.com ssl_ecdh_curve":  {"tls.groups.explicit-no-hybrid", "change", "?SecP384r1MLKEM1024/secp384r1"},
		"http > server done.example.com ssl_ecdh_curve": {"", "compliant", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("%d findings: %+v", len(got), fs)
	}
	for subj, w := range want {
		f := got[subj]
		if f.Rule != w[0] || string(f.Status) != w[1] || f.Target != w[2] {
			t.Errorf("%s: %s %s %q", subj, f.Rule, f.Status, f.Target)
		}
	}
	// The same configuration on OpenSSL 3.0 is blocked, and unknown is assisted.
	fs, _, _ = Nginx(repo, OpenSSLVersion{3, 0, 13, true})
	if f := byRule(fs)["http ssl_ecdh_curve"]; f.Status != Blocked {
		t.Fatalf("3.0: %s", f.Status)
	}
	fs, _, _ = Nginx(repo, OpenSSLVersion{})
	if f := byRule(fs)["http ssl_ecdh_curve"]; f.Status != Assisted || f.Check == "" {
		t.Fatalf("unknown: %s", f.Status)
	}
	// The edit changes the argument and nothing else.
	fs, _, _ = Nginx(repo, OpenSSLVersion{3, 5, 4, true})
	e, err := NginxEdit(repo, byRule(fs)["http > server api.example.com ssl_ecdh_curve"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.After, "ssl_ecdh_curve ?X25519MLKEM768/X25519;\n") || strings.Count(e.After, "\n") != strings.Count(e.Before, "\n") ||
		strings.Replace(e.After, "ssl_ecdh_curve ?X25519MLKEM768/X25519;", `ssl_ecdh_curve "X25519MLKEM768:X25519";`, 1) != e.Before {
		t.Fatalf("edit:\n%s", e.After)
	}
}

func TestNginxParseErrors(t *testing.T) {
	for _, src := range []string{"http {", "}", "a \"b;", "server { listen 443 }"} {
		if _, err := ParseNginx("x.conf", src); err == nil {
			t.Errorf("%q parsed", src)
		}
	}
}

func TestELB(t *testing.T) {
	b, _ := os.ReadFile(filepath.Join(repo, "infra/lb.tf"))
	fs := ELBTerraform("infra/lb.tf", string(b))
	got := byRule(fs)
	if len(fs) != 3 || got["aws_lb_listener.https"].Target != "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" ||
		got["aws_lb_listener.legacy"].Status != Assisted || got["aws_lb_listener.legacy"].Current != "ELBSecurityPolicy-2016-08 (default)" ||
		got["aws_lb_listener.pq"].Status != Compliant {
		t.Fatalf("%+v", fs)
	}
	e, _ := ELBTerraformEdit(repo, got["aws_lb_listener.https"])
	if !strings.Contains(e.After, `ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"`) {
		t.Fatalf("edit:\n%s", e.After)
	}
	e, _ = ELBTerraformEdit(repo, got["aws_lb_listener.legacy"])
	if !strings.Contains(e.After, "  protocol          = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n  certificate_arn   = aws_acm_certificate.old.arn") {
		t.Fatalf("insert:\n%s", e.After)
	}
	b, _ = os.ReadFile(filepath.Join(repo, "cfn/listener.yaml"))
	cf := ELBCloudFormation("cfn/listener.yaml", string(b))
	if len(cf) != 1 || cf[0].Target != "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" || cf[0].Line != 7 {
		t.Fatalf("cfn: %+v", cf)
	}
}

func TestSSHD(t *testing.T) {
	for _, c := range []struct {
		banner, status, target string
	}{
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "blocked", ""},
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", "change", "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512"},
		{"SSH-2.0-OpenSSH_9.9", "change", "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512"},
		{"SSH-2.0-OpenSSH_10.0", "change", "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512"},
		{"", "assisted", "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512"},
	} {
		fs := SSHD(repo, ParseSSHBanner(c.banner))
		if len(fs) != 1 {
			t.Fatalf("%d findings", len(fs))
		}
		f := fs[0]
		// The drop-in is read first (Include at the top), so its value wins.
		if f.File != "ssh/sshd_config.d/10-hardening.conf" || string(f.Status) != c.status || (c.target != "" && f.Target != c.target) {
			t.Errorf("%q: %s %s %q", c.banner, f.File, f.Status, f.Target)
		}
	}
	f := SSHD(repo, ParseSSHBanner("SSH-2.0-OpenSSH_9.6p1"))[0]
	e, _ := SSHDEdit(repo, f)
	if !strings.Contains(e.After, "\nKexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,") {
		t.Fatalf("edit:\n%s", e.After)
	}
}

func TestGoToolchain(t *testing.T) {
	for _, c := range []struct {
		mod, dock string
		answer    [2]int
		want      string
	}{
		{"module m\ngo 1.24\n", "", [2]int{}, "go >=1.24"},
		{"module m\ngo 1.22\ntoolchain go1.24.3\n", "", [2]int{}, "go >=1.24"},
		{"module m\ngo 1.20\n", "", [2]int{}, "unknown"},                               // before 1.21 the go line binds nothing
		{"module m\ngo 1.20\n", "", [2]int{1, 25}, "go 1.25"},                          // so an answer is used
		{"module m\ngo 1.24\n", "FROM golang:1.23-alpine AS b\n", [2]int{}, "go 1.23"}, // the image names the build
		{"module m\ngo 1.22\n", "", [2]int{1, 26}, "go 1.26"},                          // an answer above the bound
		{"module m\ngo 1.24\n", "", [2]int{1, 23}, "go 1.24"},                          // an answer below the bound cannot build it
	} {
		if got := GoToolchain(c.mod, c.dock, c.answer).String(); got != c.want {
			t.Errorf("%q %q %v: %s, want %s", c.mod, c.dock, c.answer, got, c.want)
		}
	}
	for s, want := range map[string][2]int{"1.24": {1, 24}, "go1.24.3": {1, 24}, "go version go1.25.1 linux/amd64": {1, 25}, "x": {}} {
		if got := ParseGoVersion(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

func TestParseAnswers(t *testing.T) {
	for in, want := range map[string]string{"3.5.0": "3.5.0", "OpenSSL 3.5.4": "3.5.4", "3.6": "3.6.0",
		"nginx version: nginx/1.27.4\nbuilt with OpenSSL 3.0.13 30 Jan 2024\nrunning with OpenSSL 3.5.1 1 Jul 2025\n": "3.5.1", "yes": "unknown"} {
		if got := ParseOpenSSL(in).String(); got != want {
			t.Errorf("openssl %q: %s, want %s", in, got, want)
		}
	}
	for in, want := range map[string]SSHVersion{"9.6": {9, 6, true}, "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024": {9, 6, true},
		"SSH-2.0-OpenSSH_10.0": {10, 0, true}, "no idea": {}} {
		if got := ParseOpenSSH(in); got != want {
			t.Errorf("openssh %q: %+v", in, got)
		}
	}
}

func TestGo(t *testing.T) {
	dock, _ := os.ReadFile(filepath.Join(repo, "svc/Dockerfile"))
	tc := DockerGoVersion(string(dock))
	if tc != [2]int{1, 24} {
		t.Fatalf("toolchain %v", tc)
	}
	mod, _ := os.ReadFile(filepath.Join(repo, "svc/go.mod"))
	fs := GoModule("svc/go.mod", string(mod), Toolchain{tc, true})
	if len(fs) != 1 || fs[0].Status != Change {
		t.Fatalf("go.mod: %+v", fs)
	}
	if f := GoModule("svc/go.mod", string(mod), Toolchain{[2]int{1, 23}, true}); f[0].Status != Blocked {
		t.Fatal("old toolchain must block")
	}
	if f := GoModule("svc/go.mod", string(mod), Toolchain{}); f[0].Status != Assisted || f[0].Check == "" {
		t.Fatal("unknown toolchain must be assisted")
	}
	src, _ := os.ReadFile(filepath.Join(repo, "svc/cmd/api/main.go"))
	gs := GoSource("svc/cmd/api/main.go", string(src), GoToolchain(string(mod), string(dock), [2]int{}))
	if len(gs) != 1 || gs[0].Current != "X25519, CurveP256" || gs[0].Line != 11 || gs[0].Status != Change {
		t.Fatalf("source: %+v", gs)
	}
	for tc, want := range map[Toolchain]Status{{}: Assisted, {[2]int{1, 22}, false}: Assisted, {[2]int{1, 22}, true}: Blocked,
		{[2]int{1, 24}, false}: Change, {[2]int{1, 25}, true}: Change} {
		g := GoSource("svc/cmd/api/main.go", string(src), tc)
		if g[0].Status != want || (want == Assisted) != (g[0].Check != "") {
			t.Errorf("%v: %+v", tc, g[0])
		}
		if g[0].ID != gs[0].ID {
			t.Error("the finding's identity must not depend on the toolchain")
		}
	}
	env := GoEnv("svc/Dockerfile", string(dock))
	k8s, _ := os.ReadFile(filepath.Join(repo, "k8s/api.yaml"))
	env = append(env, GoEnv("k8s/api.yaml", string(k8s))...)
	if len(env) != 2 {
		t.Fatalf("env: %+v", env)
	}
	e, _ := GoEnvEdit(repo, env[0])
	if !strings.Contains(e.After, "ENV GODEBUG=http2client=0\n") {
		t.Fatalf("env edit:\n%s", e.After)
	}
}

// TestGoEditsTakeEffect builds the fixture service before and after the
// go.mod and source edits with the local toolchain and reads the groups
// its client offers. It needs the go command.
func TestGoEditsTakeEffect(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	dir := t.TempDir()
	write := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755)
		os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644)
	}
	mod, _ := os.ReadFile(filepath.Join(repo, "svc/go.mod"))
	write("go.mod", string(mod))
	write("main.go", offerProgram)
	offers := func() string {
		cmd := exec.Command("go", "run", ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := offers(); strings.Contains(got, "X25519MLKEM768") {
		t.Fatalf("go 1.22 module offered the hybrid: %s", got)
	}
	f := GoModule("go.mod", string(mod), Toolchain{[2]int{1, 24}, true})[0]
	e, err := GoModuleEdit(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	write("go.mod", e.After)
	if got := offers(); !strings.HasPrefix(got, "[X25519MLKEM768 ") {
		t.Fatalf("after godebug tlsmlkem=1: %s", got)
	}
}

const offerProgram = `package main

import (
	"crypto/tls"
	"fmt"
	"net"
)

func main() {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err == nil {
			c.Close()
		}
	}()
	conn, _ := ln.Accept()
	tls.Server(conn, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		fmt.Println(h.SupportedCurves)
		return nil, fmt.Errorf("stop")
	}}).Handshake()
}
`

func TestGoSourceEditCompiles(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	src, _ := os.ReadFile(filepath.Join(repo, "svc/cmd/api/main.go"))
	f := GoSource("svc/cmd/api/main.go", string(src), Toolchain{[2]int{1, 24}, true})[0]
	e, err := GoSourceEdit(repo, f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.After, "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}") {
		t.Fatalf("edit:\n%s", e.After)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.24\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(e.After), 0o644)
	cmd := exec.Command("go", "run", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "3" {
		t.Fatalf("edited source does not build and run: %v\n%s", err, out)
	}
}

// TestTwinCoversTemplates checks that the lab's load-balancer twin has a
// listener for every policy the ELB template can move from or to, so no
// policy change reaches a customer without a measured matrix behind it.
func TestTwinCoversTemplates(t *testing.T) {
	b, err := os.ReadFile("../../deploy/terraform/lab/main.tf")
	if err != nil {
		t.Skip(err)
	}
	s := string(b)
	block := s[strings.Index(s, "twin_policies = ["):]
	block = block[:strings.Index(block, "]")]
	have := map[string]bool{}
	for _, m := range regexp.MustCompile(`"(ELBSecurityPolicy-[^"]+)"`).FindAllStringSubmatch(block, -1) {
		have[m[1]] = true
	}
	need := []string{ELBPolicyDefault, ELBRecommended}
	for from, to := range pqTwin {
		need = append(need, from, to)
	}
	for _, n := range need {
		if !have[n] {
			t.Errorf("twin lacks %s", n)
		}
	}
	if len(have) > 50 {
		t.Errorf("%d listeners: over the default per-load-balancer listener quota (50)", len(have))
	}
}

func TestOtherStacks(t *testing.T) {
	ha := "global\n    ssl-default-bind-curves X25519:P-256\nfrontend web\n    bind :443 ssl crt /etc/ssl/site.pem curves P-384:P-521\n    bind :8443 ssl crt /etc/ssl/site.pem curves ?X25519MLKEM768/X25519\n"
	fs := HAProxy("haproxy.cfg", ha, OpenSSLVersion{3, 5, 1, true})
	if len(fs) != 2 || fs[0].Target != "?X25519MLKEM768/X25519:P-256" || fs[1].Target != "?SecP384r1MLKEM1024/P-384:P-521" || fs[0].Status != Change {
		t.Fatalf("%+v", fs)
	}
	dir := t.TempDir()
	os.WriteFile(dir+"/haproxy.cfg", []byte(ha), 0o644)
	e, err := ListEdit(dir, fs[0])
	if err != nil || !strings.Contains(e.After, "ssl-default-bind-curves ?X25519MLKEM768/X25519:P-256\n") || strings.Count(e.After, "\n") != strings.Count(ha, "\n") {
		t.Fatalf("%v %s", err, e.After)
	}
	ap := Apache("ssl.conf", "<VirtualHost *:443>\n  SSLOpenSSLConfCmd Groups X25519:prime256v1\n</VirtualHost>\n", OpenSSLVersion{3, 0, 13, true})
	if len(ap) != 1 || ap[0].Status != Blocked || !strings.Contains(ap[0].Meta["verify"], "configtest does not apply") {
		t.Fatalf("%+v", ap)
	}
	cd := Caddy("Caddyfile", "example.com {\n  tls {\n    curves x25519 secp256r1\n  }\n}\n")
	ev := Envoy("envoy.yaml", "tls_params:\n  ecdh_curves:\n  - X25519\n  - P-256\n")
	if len(cd) != 1 || cd[0].Target != "x25519mlkem768 x25519 secp256r1" || len(ev) != 1 || ev[0].Current != "X25519,P-256" {
		t.Fatalf("%+v %+v", cd, ev)
	}
}
