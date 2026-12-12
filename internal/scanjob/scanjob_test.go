package scanjob

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/kex"
)

// Archive packs directories into one GitHub-style tarball.
func Archive(t testing.TB, roots map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for prefix, root := range roots {
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			b, _ := os.ReadFile(p)
			tw.WriteHeader(&tar.Header{Name: "acme-infra-0123abc/" + prefix + filepath.ToSlash(rel), Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
			tw.Write(b)
			return nil
		})
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestRun(t *testing.T) {
	a := Archive(t, map[string]string{"": "../collect/testdata/repo", "svc-tree/": "../kex/testdata/repo"})
	res, err := Run(bytes.NewReader(a), Input{Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), Margin: 7 * 24 * time.Hour,
		OpenSSL: kex.OpenSSLVersion{Major: 3, Minor: 5, Patch: 4, Known: true}, SSH: kex.ParseSSHBanner("SSH-2.0-OpenSSH_9.6p1")})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]int{}
	for _, f := range res.Findings {
		by[f.Surface]++
	}
	if by["cert"] != 15 || by["tls"] < 10 || by["ssh"] != 1 {
		t.Fatalf("findings by surface: %v", by)
	}
	kinds := map[string]int{}
	for _, c := range res.Changes {
		if !c.Pass {
			t.Errorf("%s %s failed: %+v", c.FID, c.Template, c.Results)
		}
		kinds[strings.SplitN(c.Template, "@", 2)[0]]++
		for _, f := range c.Files {
			if f.After == "" || f.BeforeSHA256 == f.AfterSHA256 || !strings.HasPrefix(f.Diff, "--- a/") {
				t.Errorf("%s: file %s malformed", c.FID, f.Path)
			}
		}
	}
	t.Logf("changes by template: %v", kinds)
	// Each key-exchange change names the server version its lab run must
	// cover: from the answers, from the module's image, or the policy pair.
	for _, c := range res.Changes {
		var want string
		switch strings.SplitN(c.Template, "@", 2)[0] {
		case "kex/nginx":
			want = "openssl 3.5"
		case "kex/sshd":
			want = "openssh 9.6"
		case "kex/go-mod", "kex/go-source":
			want = "go 1.24" // svc/Dockerfile: FROM golang:1.24
		case "kex/elb-terraform":
			if !strings.HasPrefix(c.Server, "elb ELBSecurityPolicy-") || !strings.Contains(c.Server, " -> ELBSecurityPolicy-") {
				t.Errorf("%s: server %q", c.Template, c.Server)
			}
			continue
		case "kex/go-env":
			if c.Server != "go 1.24" && c.Server != "unknown" { // a Dockerfile names its build; a manifest does not
				t.Errorf("%s: server %q", c.Template, c.Server)
			}
			continue
		default:
			if c.Server != "" {
				t.Errorf("%s: certificate change with a server %q", c.Template, c.Server)
			}
			continue
		}
		if c.Server != want {
			t.Errorf("%s: server %q, want %q", c.Template, c.Server, want)
		}
	}
	for _, want := range []string{"kex/nginx", "kex/elb-terraform", "kex/sshd", "kex/go-mod", "kex/go-source", "kex/go-env", "cert/certbot", "cert/acm-terraform"} {
		if kinds[want] == 0 {
			t.Errorf("no %s change", want)
		}
	}
	if len(res.Problems) > 0 {
		t.Logf("problems: %v", res.Problems)
	}
}

// TestPKIAndOverrides covers Stage 4's additions to the scan: the PKI
// graph and its findings, a file overridden before scanning (the planner's
// re-scan) and a file returned after it (the planner's input). Paths that
// leave the tree, name a link or name nothing are refused.
func TestPKIAndOverrides(t *testing.T) {
	a := Archive(t, map[string]string{"": "../pki/testdata/repo"})
	in := Input{Now: time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC), Margin: 7 * 24 * time.Hour}
	res, err := Run(bytes.NewReader(a), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.PKI == nil || len(res.PKI.Issuers) == 0 || len(res.PKI.Channels) == 0 {
		t.Fatalf("no PKI graph: %+v", res.PKI)
	}
	status := map[string]string{}
	for _, f := range res.Findings {
		if f.Surface == "pki" {
			status[f.Subject] = f.Status + " " + f.Current + " -> " + f.Target
		}
	}
	t.Logf("pki findings: %v", status)
	if !strings.HasPrefix(status["aws_acmpca_certificate_authority.issuing"], "quantum-vulnerable P-256 -> P-384 (interim)") ||
		!strings.HasPrefix(status["step-ca:step/ca.json"], "unknown") || status["vault_pki_secret_backend_role.svc"] != "" {
		t.Fatalf("pki findings: %v", status)
	}

	// The planner's round: read a file, change it, scan again.
	in.Extract = []string{"infra/pca.tf", "nope.tf", "../etc/passwd"}
	res, err = Run(bytes.NewReader(a), in)
	if err != nil {
		t.Fatal(err)
	}
	src := res.Extracted["infra/pca.tf"]
	if !strings.Contains(src, "EC_prime256v1") || len(res.Extracted) != 1 || len(res.Problems) != 2 {
		t.Fatalf("extracted %d files, problems %v", len(res.Extracted), res.Problems)
	}
	in.Extract = []string{"infra/pca.tf"}
	in.Overrides = map[string]string{"infra/pca.tf": strings.ReplaceAll(src, "EC_prime256v1", "EC_secp384r1")}
	res, err = Run(bytes.NewReader(a), in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Extracted["infra/pca.tf"], "EC_secp384r1") {
		t.Fatal("the override was not scanned")
	}
	for _, f := range res.Findings {
		if f.Subject == "aws_acmpca_certificate_authority.issuing" && f.Current != "P-384" {
			t.Fatalf("after the override the issuer is %s", f.Current)
		}
	}
	for _, bad := range []string{"../x", "/etc/passwd", "infra/../infra/pca.tf", "missing.tf", "infra"} {
		in.Overrides = map[string]string{bad: "x"}
		if _, err := Run(bytes.NewReader(a), in); err == nil {
			t.Errorf("override %q accepted", bad)
		}
	}
}
