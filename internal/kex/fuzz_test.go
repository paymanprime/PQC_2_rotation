package kex

import (
	"os"
	"testing"
)

// Parsers that read customer files must not panic or hang on any input.
func FuzzParseNginx(f *testing.F) {
	for _, p := range []string{"testdata/repo/nginx/nginx.conf", "testdata/repo/nginx/conf.d/api.conf"} {
		b, _ := os.ReadFile(p)
		f.Add(string(b))
	}
	f.Add(`http { server { ssl_ecdh_curve "X25519:prime256v1"; } }`)
	f.Fuzz(func(t *testing.T, src string) {
		ds, err := ParseNginx("f", src)
		if err == nil {
			// NginxEdit splices at a simple directive's offsets, so they must
			// span the directive and end at its ';'.
			var walk func([]*Directive)
			walk = func(ds []*Directive) {
				for _, d := range ds {
					if d.Block != nil {
						walk(d.Block)
						continue
					}
					if d.Start < 0 || d.End > len(src) || d.Start >= d.End || src[d.End-1] != ';' {
						t.Fatalf("directive %q offsets %d..%d in %d bytes", d.Name, d.Start, d.End, len(src))
					}
				}
			}
			walk(ds)
		}
		parseGroups(src)
	})
}

func FuzzOtherStacks(f *testing.F) {
	f.Add("global\n ssl-default-bind-curves X25519:P-256\n bind :443 ssl curves P-384\n")
	f.Add("SSLOpenSSLConfCmd Groups X25519\ncurves x25519\necdh_curves:\n - X25519\n")
	f.Fuzz(func(t *testing.T, src string) {
		HAProxy("h", src, OpenSSLVersion{})
		Apache("a", src, OpenSSLVersion{})
		Caddy("c", src)
		Envoy("e", src)
		GoEnv("d", src)
		IngressNginx("i", src)
		ELBTerraform("t", src)
		GoSource("g.go", src, Toolchain{})
		GoModule("go.mod", src, Toolchain{})
	})
}
