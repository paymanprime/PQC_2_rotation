// Command labrun runs the key-exchange templates in the lab and writes one
// lab run per template and server version into a directory, by default the
// one the App embeds (internal/labruns/runs). Review the files like code
// before committing them: a run there lets the App open pull requests for
// its template on its server version.
//
//	labrun [-out dir] [-where sandbox|lab] [-only go,sshd,nginx,haproxy,apache,elb]
//	       [-nginx path] [-haproxy path] [-apache path]
//	       [-twin listeners.json -twin-name name -twin-ca ca.pem]
//	       [-prune] [-strict]
//
// -prune removes the runs in -out that the new ones supersede (same
// template, server version and place), so the embedded set keeps one run
// each. -strict exits 1 when a run does not verify its template: the
// monthly rehearsal uses it so that a failing rollback is seen.
//
// The Go templates need the go command; the sshd template needs OpenSSH
// and root; the nginx, HAProxy and Apache templates need servers that run
// with OpenSSL 3.5 or later (deploy/lab/Dockerfile has Debian 13's); the
// load-balancer template needs the policy twin, whose listeners come from
// `terraform output -json twin_listeners` in deploy/terraform/lab. Runs
// are labelled with -where: "lab" is the isolated lab VPC, "sandbox" any
// other machine.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/lab"
	"github.com/paymanprime/rotation_pqc/internal/labrun"
	"github.com/paymanprime/rotation_pqc/internal/labruns"
)

func main() {
	out := flag.String("out", "internal/labruns/runs", "directory to write runs to")
	where := flag.String("where", "sandbox", "sandbox or lab")
	only := flag.String("only", "go,sshd", "templates to run: go, sshd, nginx, haproxy, apache, elb")
	nginx := flag.String("nginx", "", "nginx binary built with OpenSSL 3.5 or later")
	haproxy := flag.String("haproxy", "", "haproxy binary running with OpenSSL 3.5 or later")
	apache := flag.String("apache", "", "apache2 binary whose mod_ssl loads OpenSSL 3.5 or later")
	twin := flag.String("twin", "", "JSON map of policy name to host:port (terraform output -json twin_listeners)")
	twinName := flag.String("twin-name", "", "the name on the twin's certificate")
	twinCA := flag.String("twin-ca", "", "PEM roots that verify the twin's certificate (default: the system's)")
	prune := flag.Bool("prune", false, "remove the runs in -out that the new runs supersede")
	strict := flag.Bool("strict", false, "exit 1 when a run does not verify its template")
	flag.Parse()
	if *where != "sandbox" && *where != "lab" {
		fmt.Fprintln(os.Stderr, "-where must be sandbox or lab")
		os.Exit(2)
	}
	look := func(name string, alt ...string) string {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
		for _, a := range alt {
			if _, err := os.Stat(a); err == nil {
				return a
			}
		}
		return ""
	}
	dir, err := os.MkdirTemp("", "labrun-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer os.RemoveAll(dir)
	o := labrun.Options{Dir: dir, Go: look("go"), OpenSSL: look("openssl"), SSH: look("ssh"), SSHD: look("sshd", "/usr/sbin/sshd"),
		Keygen: look("ssh-keygen"), Where: *where, Log: func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	var runs []labruns.Run
	want := map[string]bool{}
	for _, x := range strings.Split(*only, ",") {
		want[strings.TrimSpace(x)] = true
	}
	failed := false
	if want["go"] {
		if o.Go == "" {
			fmt.Fprintln(os.Stderr, "skipping the Go templates: no go command")
		} else if rs, err := labrun.GoRuns(ctx, o); err != nil {
			fmt.Fprintln(os.Stderr, "Go templates:", err)
			failed = true
		} else {
			runs = append(runs, rs...)
		}
	}
	if want["sshd"] {
		if o.SSH == "" || o.SSHD == "" || o.Keygen == "" || os.Getuid() != 0 {
			fmt.Fprintln(os.Stderr, "skipping the sshd template: needs OpenSSH and root")
		} else if r, err := labrun.SSHDRun(ctx, o); err != nil {
			fmt.Fprintln(os.Stderr, "sshd template:", err)
			failed = true
		} else {
			runs = append(runs, r)
		}
	}
	if want["nginx"] {
		if *nginx == "" {
			fmt.Fprintln(os.Stderr, "skipping the nginx template: no -nginx")
		} else if r, err := labrun.NginxRun(ctx, o, *nginx); err != nil {
			fmt.Fprintln(os.Stderr, "nginx template:", err)
			failed = true
		} else {
			runs = append(runs, r)
		}
	}
	for _, st := range []struct {
		name, bin string
		run       func(context.Context, labrun.Options, string) (labruns.Run, error)
	}{{"haproxy", *haproxy, labrun.HAProxyRun}, {"apache", *apache, labrun.ApacheRun}} {
		if !want[st.name] {
			continue
		}
		if st.bin == "" {
			fmt.Fprintf(os.Stderr, "skipping the %s template: no -%s\n", st.name, st.name)
		} else if r, err := st.run(ctx, o, st.bin); err != nil {
			fmt.Fprintf(os.Stderr, "%s template: %v\n", st.name, err)
			failed = true
		} else {
			runs = append(runs, r)
		}
	}
	if want["elb"] {
		if *twin == "" || *twinName == "" {
			fmt.Fprintln(os.Stderr, "skipping the load-balancer template: no -twin and -twin-name")
		} else if rs, err := elbRuns(ctx, o, *twin, *twinName, *twinCA); err != nil {
			fmt.Fprintln(os.Stderr, "load-balancer template:", err)
			failed = true
		} else {
			runs = append(runs, rs...)
		}
	}
	if *prune {
		removed, err := labrun.Prune(*out, runs)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, p := range removed {
			fmt.Printf("superseded  %s\n", p)
		}
	}
	paths, err := labrun.Write(*out, runs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for i, r := range runs {
		verdict := "PASS"
		switch {
		case !r.Verifies():
			verdict, failed = "FAIL", failed || *strict
		case !r.Pass:
			verdict = "PASS*" // an advisory property (V4) names a peer
		}
		fmt.Printf("%s  %-18s %-12s %d peers  %s\n", verdict, r.Template, r.Server, len(r.Peers), paths[i])
		for _, p := range r.Properties {
			fmt.Printf("      %s %v  %s\n", p.Name, p.Pass, p.Detail)
		}
	}
	if failed {
		os.Exit(1)
	}
}

func elbRuns(ctx context.Context, o labrun.Options, file, name, caFile string) ([]labruns.Run, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var listeners map[string]string
	if err := json.Unmarshal(b, &listeners); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	p := &lab.PKI{Dir: o.Dir, CAFile: caFile}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		p.Roots = x509.NewCertPool()
		if !p.Roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificates", caFile)
		}
	} else if p.Roots, err = x509.SystemCertPool(); err != nil {
		return nil, err
	} else {
		p.CAFile = "/etc/ssl/certs/ca-certificates.crt"
	}
	return labrun.ELBRuns(ctx, o, listeners, name, p)
}
