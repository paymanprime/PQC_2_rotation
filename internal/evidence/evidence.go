// Package evidence assembles the record a design partner keeps for one
// change: the finding, the deadline, the diff, the verifier results, and
// later the probe that closes it. The digest covers everything else in the
// record, so any edit to a stored bundle is detectable.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/deadline"
	"github.com/paymanprime/rotation_pqc/internal/queue"
	"github.com/paymanprime/rotation_pqc/internal/template"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

const Schema = "autopilot.evidence/1"

type File struct {
	Path         string `json:"path"`
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
	Diff         string `json:"diff"`
}

type Closure struct {
	Host      string    `json:"host"`
	CheckedAt time.Time `json:"checked_at"`
	Verdict   string    `json:"verdict"`
	KeyType   string    `json:"leaf_key"`
	Chain     []string  `json:"chain"` // CA subjects with key types, leaf excluded
}

type Bundle struct {
	Schema     string               `json:"schema"`
	Tool       string               `json:"tool"`
	Templates  string               `json:"templates"`
	CreatedAt  time.Time            `json:"created_at"`
	Finding    collect.Finding      `json:"finding"`
	Status     string               `json:"status"`
	Due        time.Time            `json:"due,omitzero"`
	Catalogue  catalogue.Entry      `json:"catalogue"`
	Assessment *deadline.Assessment `json:"assessment,omitempty"`
	Target     string               `json:"target_key_type"`
	Files      []File               `json:"files"`
	Commands   []string             `json:"commands"`
	Results    []verify.Result      `json:"results"`
	Closure    *Closure             `json:"closure,omitempty"`
	Digest     string               `json:"digest"`
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// New builds and seals a bundle.
func New(tool string, now time.Time, it queue.Item, c template.Change, results []verify.Result) Bundle {
	b := Bundle{Schema: Schema, Tool: tool, Templates: c.Template, CreatedAt: now.UTC(), Finding: it.Finding,
		Status: it.Status, Due: it.Due, Catalogue: it.Catalogue, Assessment: it.Assessment, Target: c.Target,
		Commands: c.Commands, Results: results}
	for _, f := range c.Files {
		b.Files = append(b.Files, File{Path: f.Path, BeforeSHA256: sum(f.Before), AfterSHA256: sum(f.After),
			Diff: verify.Unified(f.Path, f.Before, f.After)})
	}
	b.Digest = b.compute()
	return b
}

// canonical is the bundle as JSON with the digest blank. encoding/json
// writes struct fields in declaration order and map keys sorted; HTML
// escaping is off so the bytes match what other tools write. Stage 4 moves
// to RFC 8785 canonical JSON when bundles join a hash chain.
func (b Bundle) canonical() []byte {
	b.Digest = ""
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(b)
	return buf.Bytes()
}

func (b Bundle) compute() string { h := sha256.Sum256(b.canonical()); return hex.EncodeToString(h[:]) }

// Valid reports whether the digest matches the content.
func (b Bundle) Valid() bool { return b.Digest == b.compute() }

// Close records the post-merge probe and reseals the bundle.
func (b *Bundle) Close(c Closure) {
	b.Closure = &c
	b.Digest = b.compute()
}

// Marshal writes the bundle as indented JSON.
func (b Bundle) Marshal() []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(b)
	return buf.Bytes()
}
