// Package labruns is the record of lab runs: which key-exchange template
// was run, on which server version, against which peers, and whether the
// properties V2 to V6 and V8 held. Those properties belong to a
// template on a server version and a population of clients, not to one
// repository, so they are established once in the lab and every change
// cites the run for its template and version. A change with no passing run
// is unverified and cannot be opened as a pull request.
//
// Runs are JSON files under runs/, written by cmd/labrun and embedded in
// the binary, so the set a release trusts is fixed at build time and
// reviewed like code.
package labruns

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"
)

//go:embed runs
var files embed.FS

// Schema names the format of a run file.
const Schema = "autopilot.labrun/1"

// Property is one of V2, V3, V5, V6 or V8 over the whole matrix.
type Property struct {
	Name     string   `json:"name"`
	Pass     bool     `json:"pass"`
	Detail   string   `json:"detail"`
	Failures []string `json:"failures,omitempty"`
}

// Peer is one client build in the matrix and what it did against the
// baseline (B), the candidate (C) and the rollback (R).
type Peer struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Baseline  string `json:"baseline"`
	Candidate string `json:"candidate"`
	Rollback  string `json:"rollback"`
}

// Run is one lab run.
type Run struct {
	Schema    string `json:"schema"`
	ID        string `json:"id"`
	Template  string `json:"template"` // kex/sshd@1
	Server    string `json:"server"`   // the version the run covers: "openssh 9.6", "go 1.27", "openssl 3.5"
	ServerRaw string `json:"server_detail"`
	// Where names the machine: "lab" is the isolated lab VPC of Section 9;
	// "sandbox" is a development machine with the same code, which runs the
	// same matrix with fewer peers.
	Where      string     `json:"where"`
	Tool       string     `json:"tool"` // version of cmd/labrun
	Started    time.Time  `json:"started"`
	Finished   time.Time  `json:"finished"`
	Baseline   string     `json:"baseline"`  // the setting before the change
	Candidate  string     `json:"candidate"` // the setting the template writes
	Peers      []Peer     `json:"peers"`
	Properties []Property `json:"properties"`
	Pass       bool       `json:"pass"`
	Digest     string     `json:"digest"`
}

func (r Run) canonical() []byte {
	r.Digest = ""
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(r)
	return buf.Bytes()
}

// Seal sets Pass from the properties and the digest from the content.
func (r *Run) Seal() {
	r.Pass = len(r.Properties) > 0
	for _, p := range r.Properties {
		r.Pass = r.Pass && p.Pass
	}
	h := sha256.Sum256(r.canonical())
	r.Digest = hex.EncodeToString(h[:])
}

// Valid reports whether the digest matches and Pass agrees with the
// properties.
func (r Run) Valid() bool {
	h := sha256.Sum256(r.canonical())
	pass := len(r.Properties) > 0
	for _, p := range r.Properties {
		pass = pass && p.Pass
	}
	return r.Digest == hex.EncodeToString(h[:]) && pass == r.Pass && r.Schema == Schema
}

// Properties every key-exchange run must report.
var Required = []string{"V2", "V3", "V4", "V5", "V6", "V8"}

// Advisory properties are reported and cited but do not withhold a
// change: a V4 failure names a client that retries without the hybrid
// after a failed handshake. The change is still an improvement for every
// other client, and the pull request and the canary point at that one.
var Advisory = map[string]bool{"V4": true}

// MaxAge is how old a run may be and still stand behind a change. The lab
// runs again every month (the rollback rehearsal of Stage 3, Section 12),
// so a run older than a month and a few days means the rehearsal did not
// run or did not pass, and the template is not offered until it does.
const MaxAge = 35 * 24 * time.Hour

// Verifies reports whether the run stands behind its template: every
// property that is not advisory holds.
func (r Run) Verifies() bool {
	if len(r.Properties) == 0 {
		return false
	}
	for _, p := range r.Properties {
		if !p.Pass && !Advisory[p.Name] {
			return false
		}
	}
	return true
}

// Fresh reports whether the run is recent enough to stand behind a change
// at the given time.
func (r Run) Fresh(now time.Time) bool { return now.Sub(r.Finished) <= MaxAge }

// Registry looks runs up by template and server version.
type Registry struct{ runs []Run }

// New checks and indexes runs: each must be valid, report every required
// property and have a unique identifier.
func New(runs []Run) (*Registry, error) {
	seen := map[string]bool{}
	for _, r := range runs {
		if !r.Valid() {
			return nil, fmt.Errorf("run %s: digest or pass does not match its content", r.ID)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("run %s: listed twice", r.ID)
		}
		seen[r.ID] = true
		have := map[string]bool{}
		for _, p := range r.Properties {
			have[p.Name] = true
		}
		for _, n := range Required {
			if !have[n] {
				return nil, fmt.Errorf("run %s: no %s", r.ID, n)
			}
		}
	}
	rs := append([]Run(nil), runs...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Finished.After(rs[j].Finished) })
	return &Registry{rs}, nil
}

// Embedded is the registry built into this binary.
func Embedded() (*Registry, error) {
	var runs []Run
	err := fs.WalkDir(files, "runs", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		b, err := files.ReadFile(p)
		if err != nil {
			return err
		}
		var r Run
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		runs = append(runs, r)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return New(runs)
}

// For returns the latest run of a template on a server version. A failing
// run is returned too, so that a change can say why it is not verified.
func (g *Registry) For(template, server string) (Run, bool) {
	if g == nil {
		return Run{}, false
	}
	for _, r := range g.runs {
		if r.Template == template && r.Server == server {
			return r, true
		}
	}
	return Run{}, false
}

// ByID returns a run by its identifier.
func (g *Registry) ByID(id string) (Run, bool) {
	if g == nil {
		return Run{}, false
	}
	for _, r := range g.runs {
		if r.ID == id {
			return r, true
		}
	}
	return Run{}, false
}

// All lists the runs, latest first.
func (g *Registry) All() []Run {
	if g == nil {
		return nil
	}
	return append([]Run(nil), g.runs...)
}
