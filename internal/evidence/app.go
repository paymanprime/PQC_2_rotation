package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// AppSchema names the record the App keeps for each merged pull request.
// It differs from Bundle, which the command-line tool writes for one
// certificate change: the App's changes also cover key exchange, and it
// knows the pull request, the merge and the lab run that stands behind a
// template.
const AppSchema = "autopilot.evidence.app/1"

// AppFinding is the finding as the scan saw it.
type AppFinding struct {
	FID     string     `json:"fid"`
	Surface string     `json:"surface"`
	Rule    string     `json:"rule"`
	Client  string     `json:"client"`
	File    string     `json:"file,omitempty"`
	Line    int        `json:"line,omitempty"`
	Subject string     `json:"subject"`
	Current string     `json:"current"`
	Target  string     `json:"target,omitempty"`
	Status  string     `json:"status"`
	Due     *time.Time `json:"due,omitempty"`
}

// Check is one offline or lab property as the scan recorded it.
type Check struct {
	Property string `json:"property"`
	Pass     bool   `json:"pass"`
	Detail   string `json:"detail"`
}

// Probe is one post-merge look at the endpoint.
type Probe struct {
	CheckedAt time.Time `json:"checked_at"`
	Verdict   string    `json:"verdict,omitempty"`      // the chain verdict, for certificates
	PQ        string    `json:"post_quantum,omitempty"` // yes, no, mixed or unknown, for key exchange
	Problem   string    `json:"problem,omitempty"`
	Addresses int       `json:"addresses"`
	Closes    bool      `json:"closes"`
}

// Record is sealed by Digest, the SHA-256 of the record as JSON with the
// digest blank; Seal recomputes it after every change.
type Record struct {
	Schema      string     `json:"schema"`
	Repository  string     `json:"repository"`
	Finding     AppFinding `json:"finding"`
	Template    string     `json:"template"`
	LabRun      string     `json:"lab_run,omitempty"` // the lab run that verified the template, for key exchange
	Branch      string     `json:"branch"`
	PullRequest int        `json:"pull_request"`
	Commit      string     `json:"commit"`
	MergeCommit string     `json:"merge_commit,omitempty"`
	MergedAt    time.Time  `json:"merged_at"`
	Files       []File     `json:"files"`
	Checks      []Check    `json:"checks"`
	ProbeHost   string     `json:"probe_host,omitempty"`
	Probes      []Probe    `json:"probes,omitempty"`
	Outcome     string     `json:"outcome,omitempty"` // pass, not-probeable or gave-up
	ClosedAt    *time.Time `json:"closed_at,omitempty"`
	Digest      string     `json:"digest"`
}

func (r Record) canonical() []byte {
	r.Digest = ""
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(r)
	return buf.Bytes()
}

// Seal sets the digest.
func (r *Record) Seal() {
	h := sha256.Sum256(r.canonical())
	r.Digest = hex.EncodeToString(h[:])
}

// Valid reports whether the digest matches the content.
func (r Record) Valid() bool {
	h := sha256.Sum256(r.canonical())
	return r.Digest == hex.EncodeToString(h[:])
}

// Close records the outcome and reseals the record.
func (r *Record) Close(outcome string, at time.Time) {
	t := at.UTC()
	r.Outcome, r.ClosedAt = outcome, &t
	r.Seal()
}
