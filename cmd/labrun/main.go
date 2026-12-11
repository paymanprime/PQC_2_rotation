// Command labrun runs the key-exchange templates in the lab and writes one
// lab run per template and server version into a directory, by default the
// one the App embeds (internal/labruns/runs). Review the files like code
// before committing them: a run there lets the App open pull requests for
// its template on its server version.
//
//	labrun [-out dir] [-where sandbox|lab] [-only go,sshd,nginx,elb]
//	       [-nginx path] [-twin listeners.json -twin-name name -twin-ca ca.pem]
//
// The Go templates need the go command; the sshd template needs OpenSSH
// and root; the nginx template needs an nginx built with OpenSSL 3.5 or
// later (deploy/lab/nginx-openssl35.Dockerfile builds one); the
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
	only := flag.String("only", "go,sshd", "templates to run: go, sshd, nginx, elb")
	nginx := flag.String("nginx", "", "nginx binary built with OpenSSL 3.5 or later")
	twin := flag.String("twin", "", "JSON map of policy name to host:port (terraform output -json twin_listeners)")
	twinName := flag.String("twin-name", "", "the name on the twin's certificate")
	twinCA := flag.String("twin-ca", "", "PEM roots that verify the twin's certificate (default: the system's)")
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
	paths, err := labrun.Write(*out, runs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for i, r := range runs {
		verdict := "PASS"
		if !r.Pass {
			verdict = "FAIL"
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
