package fetch

import (
	"bytes"
	"testing"
)

func FuzzExtract(f *testing.F) {
	f.Add(archive(nil, []ent{{name: "r/", typ: '5'}, {name: "r/a.conf", body: "x"}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := Default
		lim.MaxTotal, lim.MaxFiles = 1<<20, 100
		dir := t.TempDir()
		Extract(bytes.NewReader(data), dir, lim)
	})
}
