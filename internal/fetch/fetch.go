// Package fetch unpacks a repository archive inside the scan sandbox. The
// archive is hostile input: it may try to write outside the directory,
// plant links, exhaust memory or disk, or carry private keys. Extract
// refuses all of that and reports what it refused.
package fetch

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Limits bound one extraction.
type Limits struct {
	MaxFiles     int   // regular files written
	MaxFileBytes int64 // larger files are skipped, not truncated (collectors read at most 2 MiB)
	MaxTotal     int64 // uncompressed bytes read from the archive, all entries
	MaxPath      int   // bytes in a path
}

var Default = Limits{MaxFiles: 50000, MaxFileBytes: 2 << 20, MaxTotal: 2 << 30, MaxPath: 1024}

type Skip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// KeyFile is a private key found in the repository: recorded by path and
// kind only. Only its first line is examined; the rest is discarded unread.
type KeyFile struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

type Report struct {
	Commit      string    `json:"commit,omitempty"` // from git archive's pax header
	Files       int       `json:"files"`
	Bytes       int64     `json:"bytes"`
	Skipped     []Skip    `json:"skipped,omitempty"`
	PrivateKeys []KeyFile `json:"private_keys,omitempty"`
}

var ErrTooLarge = errors.New("archive exceeds the extraction limit")

type counter struct {
	r   io.Reader
	n   int64
	max int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.max {
		return n, ErrTooLarge
	}
	return n, err
}

// Extract reads a gzip-compressed tar archive as GitHub serves it (every
// entry under one top-level directory) into dir. Files are written 0600 and
// directories 0700 whatever the archive says; links, devices and paths that
// leave dir are never created.
func Extract(r io.Reader, dir string, lim Limits) (Report, error) {
	var rep Report
	gz, err := gzip.NewReader(r)
	if err != nil {
		return rep, fmt.Errorf("not a gzip stream: %w", err)
	}
	cnt := &counter{r: gz, max: lim.MaxTotal}
	tr := tar.NewReader(cnt)
	prefix := ""
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, ErrTooLarge) || cnt.n > lim.MaxTotal {
				return rep, ErrTooLarge
			}
			return rep, fmt.Errorf("corrupt archive: %w", err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			rep.Commit = h.PAXRecords["comment"]
			continue
		}
		name := h.Name
		if prefix == "" {
			first, _, _ := strings.Cut(name, "/")
			prefix = first + "/"
		}
		rel, ok := strings.CutPrefix(name, prefix)
		if !ok {
			rep.Skipped = append(rep.Skipped, Skip{name, "outside the archive's top directory"})
			continue
		}
		if rel == "" {
			continue
		}
		clean := path.Clean(rel)
		switch {
		case len(rel) > lim.MaxPath:
			rep.Skipped = append(rep.Skipped, Skip{rel[:64] + "...", "path too long"})
			continue
		case strings.HasPrefix(rel, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsRune(rel, 0) || strings.Contains(rel, "\\"):
			rep.Skipped = append(rep.Skipped, Skip{rel, "path escapes the directory"})
			continue
		}
		target := filepath.Join(dir, filepath.FromSlash(clean))
		if !strings.HasPrefix(target, filepath.Clean(dir)+string(filepath.Separator)) {
			rep.Skipped = append(rep.Skipped, Skip{rel, "path escapes the directory"})
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return rep, err
			}
			continue
		case tar.TypeReg:
		case tar.TypeSymlink, tar.TypeLink:
			rep.Skipped = append(rep.Skipped, Skip{clean, "link not followed"})
			continue
		default:
			rep.Skipped = append(rep.Skipped, Skip{clean, "not a regular file"})
			continue
		}
		if h.Size > lim.MaxFileBytes {
			rep.Skipped = append(rep.Skipped, Skip{clean, "larger than the per-file limit"})
			continue
		}
		if rep.Files >= lim.MaxFiles {
			return rep, fmt.Errorf("%w: more than %d files", ErrTooLarge, lim.MaxFiles)
		}
		br := bufio.NewReaderSize(io.LimitReader(tr, h.Size), 4096)
		head, _ := br.Peek(int(min(h.Size, 128)))
		if kind := privateKeyKind(head); kind != "" {
			rep.PrivateKeys = append(rep.PrivateKeys, KeyFile{clean, kind})
			io.Copy(io.Discard, br)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return rep, err
		}
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			rep.Skipped = append(rep.Skipped, Skip{clean, "duplicate entry"})
			continue
		}
		n, err := io.Copy(f, br)
		f.Close()
		if err != nil {
			if errors.Is(err, ErrTooLarge) {
				return rep, ErrTooLarge
			}
			return rep, err
		}
		rep.Files++
		rep.Bytes += n
	}
	return rep, nil
}

// privateKeyKind recognises PEM and OpenSSH private keys by their first line.
func privateKeyKind(head []byte) string {
	line, _, _ := bytes.Cut(bytes.TrimLeft(head, " \t\r\n"), []byte("\n"))
	s := string(line)
	if strings.HasPrefix(s, "-----BEGIN ") && strings.Contains(s, "PRIVATE KEY-----") {
		kind := strings.TrimSuffix(strings.TrimPrefix(s, "-----BEGIN "), "-----")
		return strings.TrimSpace(strings.TrimSuffix(kind, "\r"))
	}
	return ""
}
