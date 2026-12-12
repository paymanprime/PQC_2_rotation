package pki

import (
	"os"
	"testing"
)

// FuzzPKIFiles: repository files are hostile input. The collectors and the
// bundle edits never panic.
func FuzzPKIFiles(f *testing.F) {
	for _, p := range []string{"testdata/repo/k8s/issuers.yaml", "testdata/repo/k8s/bundle.yaml", "testdata/repo/k8s/ctb.yaml", "testdata/repo/infra/pca.tf"} {
		b, _ := os.ReadFile(p)
		f.Add(string(b))
	}
	f.Fuzz(func(t *testing.T, src string) {
		var g Graph
		terraform(&g, "x.tf", src)
		certManager(&g, "x.yaml", src)
		anchors(&g, "x", src)
		dockerfile(&g, "Dockerfile", src)
		AddToClusterTrustBundle(src, []byte(testNewRoot))
		AddBundleSource(src, []byte(testNewRoot))
		SwitchCertManagerIssuer(src, "payments-tls", "x")
		MergeBundle([]byte(src), []byte(testNewRoot))
	})
}
