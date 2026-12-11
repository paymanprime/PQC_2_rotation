package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ent struct {
	name, body, link string
	typ              byte
	size             int64
}

func archive(t *testing.T, es []ent) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "abc123"}})
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o777, Linkname: e.link}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
			if e.size > 0 {
				h.Size = e.size
			}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if e.size > 0 {
				tw.Write(bytes.Repeat([]byte("A"), int(e.size)))
			} else {
				tw.Write([]byte(e.body))
			}
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestHostileArchive(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(filepath.Dir(dir), "escaped")
	a := archive(t, []ent{
		{name: "acme-infra-abc123/", typ: tar.TypeDir},
		{name: "acme-infra-abc123/nginx/nginx.conf", body: "ssl_ecdh_curve X25519:prime256v1;\n"},
		{name: "acme-infra-abc123/../escaped", body: "x"},
		{name: "acme-infra-abc123/a/../../escaped2", body: "x"},
		{name: "/etc/passwd", body: "x"},
		{name: "acme-infra-abc123/link", typ: tar.TypeSymlink, link: "/etc/shadow"},
		{name: "acme-infra-abc123/hard", typ: tar.TypeLink, link: "acme-infra-abc123/nginx/nginx.conf"},
		{name: "acme-infra-abc123/dev", typ: tar.TypeChar},
		{name: "acme-infra-abc123/certs/server.key", body: "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADAN\n-----END RSA PRIVATE KEY-----\n"},
		{name: "acme-infra-abc123/ssh/id_ed25519", body: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n"},
		{name: "acme-infra-abc123/big.bin", size: 3 << 20},
		{name: "acme-infra-abc123/nginx/nginx.conf", body: "second copy"},
	})
	rep, err := Extract(bytes.NewReader(a), dir, Default)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Commit != "abc123" || rep.Files != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "nginx/nginx.conf")); !strings.Contains(string(b), "ssl_ecdh_curve") {
		t.Fatal("legitimate file missing or overwritten by the duplicate")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "nginx/nginx.conf")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	for _, p := range []string{outside, outside + "2", filepath.Join(dir, "link"), filepath.Join(dir, "hard"), filepath.Join(dir, "certs/server.key"), filepath.Join(dir, "big.bin")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s exists", p)
		}
	}
	if len(rep.PrivateKeys) != 2 || rep.PrivateKeys[0].Kind != "RSA PRIVATE KEY" || rep.PrivateKeys[1].Kind != "OPENSSH PRIVATE KEY" {
		t.Fatalf("keys: %+v", rep.PrivateKeys)
	}
	reasons := map[string]int{}
	for _, s := range rep.Skipped {
		reasons[s.Reason]++
	}
	if reasons["path escapes the directory"] != 2 || reasons["outside the archive's top directory"] != 1 || reasons["link not followed"] != 2 ||
		reasons["not a regular file"] != 1 || reasons["larger than the per-file limit"] != 1 || reasons["duplicate entry"] != 1 {
		t.Fatalf("skips: %v", reasons)
	}
}

func TestBombStops(t *testing.T) {
	// 64 MiB of zeros compresses to about 64 KiB; the limit stops it early.
	var es []ent
	for i := 0; i < 32; i++ {
		es = append(es, ent{name: "r/f" + string(rune('a'+i%26)) + string(rune('a'+i/26)), size: 2 << 20})
	}
	a := archive(t, es)
	lim := Default
	lim.MaxTotal = 8 << 20
	if _, err := Extract(bytes.NewReader(a), t.TempDir(), lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("bomb: %v (compressed %d bytes)", err, len(a))
	}
	lim = Default
	lim.MaxFiles = 3
	if _, err := Extract(bytes.NewReader(a), t.TempDir(), lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("file count: %v", err)
	}
}
