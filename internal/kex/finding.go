// Package kex finds key-exchange settings that keep a service on classical
// key exchange, and writes the smallest change that moves it to a hybrid
// post-quantum group: nginx (OpenSSL group lists), AWS load-balancer
// security policies, Go services (curve preferences, go.mod and GODEBUG)
// and OpenSSH servers. Every change is gated on the build that will run it,
// because a group name the library does not know stops the server.
package kex

import (
	"crypto/sha256"
	"encoding/hex"
)

// Status says what the platform can do with a finding.
type Status string

const (
	Change    Status = "change"    // a template applies; preconditions are met
	Assisted  Status = "assisted"  // a template applies once a person confirms a precondition
	Blocked   Status = "blocked"   // the build cannot do post-quantum key exchange; upgrade first
	Compliant Status = "compliant" // nothing to do
)

type Finding struct {
	ID      string            `json:"id"`
	Surface string            `json:"surface"` // tls, ssh
	Client  string            `json:"client"`  // nginx, elb-terraform, elb-cloudformation, elb-api, go-source, go-mod, go-godebug, sshd
	File    string            `json:"file"`
	Line    int               `json:"line"`
	Subject string            `json:"subject"`
	Rule    string            `json:"rule"`
	Current string            `json:"current"`
	Target  string            `json:"target,omitempty"`
	Status  Status            `json:"status"`
	Reason  string            `json:"reason"`
	Check   string            `json:"check,omitempty"` // how a person confirms an assisted precondition
	Meta    map[string]string `json:"meta,omitempty"`
}

func (f *Finding) finish() {
	h := sha256.Sum256([]byte(f.Client + "\x00" + f.File + "\x00" + f.Subject + "\x00" + f.Rule))
	f.ID = "k" + hex.EncodeToString(h[:4])
}

// Edit is a change to one file.
type Edit struct {
	Path   string `json:"path"`
	Before string `json:"before"`
	After  string `json:"after"`
}
