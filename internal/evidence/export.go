package evidence

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed verify.py
var verifyPy []byte

// Export writes an evidence export: the records, the signed head, both
// public keys, the CBOM, and a verifier anyone can run.
func Export(dir string, lines [][]byte, sh SignedHead, p384PEM, mldsaPEM, cbom []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for n, b := range Files(lines, sh, p384PEM, mldsaPEM, cbom) {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Zip packs an export into one archive under a top directory, so that
// unpacking it gives a directory verify.py checks as it is.
func Zip(top string, files map[string][]byte, modified time.Time) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: top + "/" + n, Method: zip.Deflate, Modified: modified.UTC()})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Files are the export's files by name.
func Files(lines [][]byte, sh SignedHead, p384PEM, mldsaPEM, cbom []byte) map[string][]byte {
	var recs strings.Builder
	for _, l := range lines {
		recs.Write(l)
		recs.WriteByte('\n')
	}
	head, _ := json.MarshalIndent(sh, "", "  ")
	files := map[string][]byte{
		"records.jsonl":  []byte(recs.String()),
		"head.json":      head,
		"ecdsa_p384.pem": p384PEM,
		"ml_dsa_65.pem":  mldsaPEM,
		"verify.py":      verifyPy,
		"README.txt": []byte("Rotation Autopilot evidence export.\n\nrecords.jsonl  one record per line, RFC 8785 canonical JSON, hash-chained\n" +
			"head.json      the last sequence number and hash, signed with ECDSA P-384 and ML-DSA-65\n" +
			"cbom.json      CycloneDX 1.6 cryptographic bill of materials at export time\n" +
			"verify.py      run: python3 verify.py <this directory>\n"),
	}
	if cbom != nil {
		files["cbom.json"] = cbom
	}
	return files
}
