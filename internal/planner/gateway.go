// Package planner is the model gateway and the planner agent (S2.9): it
// writes a change where no template exists. The agent's output is a diff
// and nothing else, and the diff goes through the same checks as a
// template's: scope, re-scan, and the verifier. Nothing an agent writes is
// merged on its word.
package planner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/redact"
)

// Request and Response are what the gateway exchanges with a provider.
type Request struct {
	System    string
	User      string
	MaxTokens int
}

type Response struct {
	Text         string
	InputTokens  int
	OutputTokens int
	Refused      bool // the provider declined the task
}

// Provider is one model API. Implementations live outside this package
// (they need the provider's SDK and credentials); tests use fakes.
type Provider interface {
	Name() string
	Complete(ctx context.Context, r Request) (Response, error)
}

// Prompt is a versioned template. Its ID names it; its version is the
// SHA-256 of the text, so a change to the words is a new version.
type Prompt struct {
	ID     string
	System string
	User   string // with {{name}} placeholders
}

func (p Prompt) Version() string {
	h := sha256.Sum256([]byte(p.System + "\x00" + p.User))
	return p.ID + "@" + hex.EncodeToString(h[:4])
}

// Call is the record of one provider call, kept for every request.
type Call struct {
	At           time.Time     `json:"at"`
	Provider     string        `json:"provider"`
	Prompt       string        `json:"prompt"` // id@version
	InputTokens  int           `json:"input_tokens"`
	OutputTokens int           `json:"output_tokens"`
	Latency      time.Duration `json:"latency"`
	Refused      bool          `json:"refused"`
	Error        string        `json:"error,omitempty"`
	Redactions   int           `json:"redactions"`
}

type Gateway struct {
	Providers []Provider // in order of preference
	Now       func() time.Time
	Calls     []Call
}

var ErrAllDeclined = errors.New("every provider declined or failed: the product falls back to templates only")

// Ask fills the prompt, redacts every value put into it, and tries the
// providers in order until one answers. It returns the answer and the
// provider's name.
func (g *Gateway) Ask(ctx context.Context, p Prompt, vars map[string]string, maxTokens int) (string, string, error) {
	user, n := p.User, 0
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, c := redact.String(vars[k])
		n += c
		user = strings.ReplaceAll(user, "{{"+k+"}}", v)
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	for _, pr := range g.Providers {
		t0 := time.Now()
		resp, err := pr.Complete(ctx, Request{System: p.System, User: user, MaxTokens: maxTokens})
		c := Call{At: now(), Provider: pr.Name(), Prompt: p.Version(), InputTokens: resp.InputTokens, OutputTokens: resp.OutputTokens,
			Latency: time.Since(t0), Refused: resp.Refused, Redactions: n}
		if err != nil {
			c.Error = err.Error()
		}
		g.Calls = append(g.Calls, c)
		if err == nil && !resp.Refused {
			return resp.Text, pr.Name(), nil
		}
	}
	return "", "", ErrAllDeclined
}

// RefusalRate is the share of calls a provider refused since a time; the
// board shows "templates only" when every provider is above the limit.
func (g *Gateway) RefusalRate(provider string, since time.Time) (float64, int) {
	n, r := 0, 0
	for _, c := range g.Calls {
		if c.Provider == provider && !c.At.Before(since) {
			n++
			if c.Refused {
				r++
			}
		}
	}
	if n == 0 {
		return 0, 0
	}
	return float64(r) / float64(n), n
}

// TemplatesOnly reports whether every provider's refusal rate over the
// window exceeds limit (with at least min calls to judge).
func (g *Gateway) TemplatesOnly(since time.Time, limit float64, min int) bool {
	for _, p := range g.Providers {
		rate, n := g.RefusalRate(p.Name(), since)
		if n < min || rate <= limit {
			return false
		}
	}
	return len(g.Providers) > 0
}

func (c Call) String() string {
	return fmt.Sprintf("%s %s in=%d out=%d refused=%v redactions=%d err=%q", c.Provider, c.Prompt, c.InputTokens, c.OutputTokens, c.Refused, c.Redactions, c.Error)
}
