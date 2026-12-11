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
	for _, want := range []string{"kex/nginx", "kex/elb-terraform", "kex/sshd", "kex/go-mod", "kex/go-source", "kex/go-env", "cert/certbot", "cert/acm-terraform"} {
		if kinds[want] == 0 {
			t.Errorf("no %s change", want)
		}
	}
	if len(res.Problems) > 0 {
		t.Logf("problems: %v", res.Problems)
	}
}
