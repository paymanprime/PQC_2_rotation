package planner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/scanjob"
	"github.com/paymanprime/rotation_pqc/internal/verify"
)

func TestApply(t *testing.T) {
	r := mrand.New(mrand.NewPCG(9, 9))
	words := []string{"listen 443 ssl;", "ssl_ecdh_curve X25519;", "", "# comment", "server {", "}", "KexAlgorithms a,b"}
	for n := 0; n < 500; n++ {
		var a, b []string
		for i := 0; i < r.IntN(30); i++ {
			a = append(a, words[r.IntN(len(words))])
		}
		b = append(b, a...)
		for k := 0; k < 1+r.IntN(3); k++ {
			switch i := r.IntN(len(b) + 1); r.IntN(3) {
			case 0:
				b = append(b[:i], append([]string{words[r.IntN(len(words))]}, b[i:]...)...)
			case 1:
				if i < len(b) {
					b = append(b[:i], b[i+1:]...)
				}
			default:
				if i < len(b) {
					b[i] = words[r.IntN(len(words))]
				}
			}
		}
		sa, sb := strings.Join(a, "\n")+"\n", strings.Join(b, "\n")+"\n"
		if sa == sb {
			continue
		}
		got, err := Apply(map[string]string{"f.conf": sa}, verify.Unified("f.conf", sa, sb))
		if err != nil || got["f.conf"] != sb {
			t.Fatalf("round trip %d: %v\n%q\n%q", n, err, got["f.conf"], sb)
		}
	}
	d := verify.Unified("f.conf", "a\nb\nc\n", "a\nB\nc\n")
	if _, err := Apply(map[string]string{"f.conf": "a\nX\nc\n"}, d); err == nil {
		t.Fatal("applied over a line the diff did not show")
	}
	if _, err := Apply(map[string]string{"g.conf": "a\nb\nc\n"}, d); err == nil {
		t.Fatal("applied to a file not given")
	}
	if ExtractDiff("Here is the fix:\n```diff\n"+d+"```\nThanks") != d {
		t.Fatal("extract")
	}
}

type fake struct {
	name    string
	fn      func(Request) (Response, error)
	prompts []string
}

func (f *fake) Name() string { return f.name }
func (f *fake) Complete(_ context.Context, r Request) (Response, error) {
	f.prompts = append(f.prompts, r.User)
	return f.fn(r)
}

func TestGateway(t *testing.T) {
	down := &fake{name: "provider-a", fn: func(Request) (Response, error) { return Response{}, errors.New("503") }}
	shy := &fake{name: "provider-b", fn: func(Request) (Response, error) { return Response{Refused: true, InputTokens: 900}, nil }}
	ok := &fake{name: "provider-c", fn: func(Request) (Response, error) {
		return Response{Text: "--- a/x\n+++ b/x\n", InputTokens: 900, OutputTokens: 40}, nil
	}}
	g := &Gateway{Providers: []Provider{down, shy, ok}}
	secret := "AKIAABCDEFGHIJKLMNOP"
	content := "aws_access_key_id = " + secret + "\nssl_ecdh_curve X25519;\n"
	_, who, err := g.Ask(context.Background(), PlanPrompt, map[string]string{"finding": "{}", "path": "x", "content": content}, 100)
	if err != nil || who != "provider-c" || len(g.Calls) != 3 {
		t.Fatal(err, who, g.Calls)
	}
	for _, f := range []*fake{down, shy, ok} {
		if strings.Contains(f.prompts[0], secret) {
			t.Fatalf("%s saw the secret", f.name)
		}
	}
	for _, c := range g.Calls {
		t.Logf("call: %s", c)
	}
	if g.Calls[0].Redactions == 0 || !g.Calls[1].Refused || g.Calls[0].Error == "" {
		t.Fatal("records")
	}
	g2 := &Gateway{Providers: []Provider{shy, &fake{name: "provider-d", fn: shy.fn}}}
	for i := 0; i < 20; i++ {
		g2.Ask(context.Background(), PlanPrompt, nil, 10)
	}
	if !g2.TemplatesOnly(time.Now().Add(-7*24*time.Hour), 0.5, 10) {
		t.Fatal("both providers refuse: should fall back to templates only")
	}
	if _, _, err := g2.Ask(context.Background(), PlanPrompt, nil, 10); !errors.Is(err, ErrAllDeclined) {
		t.Fatal(err)
	}
}

// oracle answers like a competent model: it replaces the current value
// with the target on the finding's line. It declines findings without a
// target. sloppy makes the classic mistakes: a wrong group name, or a
// second "tidy-up" edit to another file.
func oracle(mistake string) *fake {
	return &fake{name: "fake-" + mistake, fn: func(r Request) (Response, error) {
		fjs := r.User[len("Finding:\n"):strings.Index(r.User, "\n\nFile ")]
		var f scanjob.Finding
		json.Unmarshal([]byte(fjs), &f)
		rest := r.User[strings.Index(r.User, "\n\nFile ")+len("\n\nFile "):]
		path, content, _ := strings.Cut(rest, ":\n")
		content = strings.TrimSuffix(content, "\n")
		if f.Target == "" || !strings.Contains(content, f.Current) {
			return Response{Refused: true, InputTokens: len(r.User) / 4}, nil
		}
		target := f.Target
		if mistake == "wrong-name" {
			i := strings.Index(strings.ToLower(target), "mlkem768")
			if i < 0 {
				return Response{Refused: true}, nil // no group name to get wrong
			}
			target = target[:i] + "Kyber768" + target[i+len("mlkem768"):] // the pre-standard name
		}
		lines := strings.SplitAfter(content, "\n")
		if f.Line >= 1 && f.Line <= len(lines) {
			lines[f.Line-1] = strings.Replace(lines[f.Line-1], f.Current, target, 1)
		}
		after := strings.Join(lines, "")
		d := verify.Unified(path, content, after)
		if mistake == "other-file" {
			d += verify.Unified("README.md", "x\n", "y\n")
		}
		return Response{Text: "Here is the change.\n```diff\n" + d + "```\n", InputTokens: len(r.User) / 4, OutputTokens: len(d) / 4}, nil
	}}
}

// TestEvaluate runs the suite harness over findings from the accuracy
// corpus. The providers are fakes, so the rates measure the harness, not
// a model: a correct answer must pass and each kind of mistake must be
// caught by the check meant for it.
func TestEvaluate(t *testing.T) {
	in := scanjob.Input{Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), Margin: 7 * 24 * time.Hour}
	dirs, _ := filepath.Glob("../corpus/testdata/cases/*")
	sort.Strings(dirs)
	tasks, err := SuiteTasks(dirs, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) < 8 {
		t.Fatalf("only %d tasks", len(tasks))
	}
	for _, mode := range []string{"correct", "wrong-name", "other-file"} {
		p := &Planner{G: &Gateway{Providers: []Provider{oracle(mode)}}, Input: in}
		rep, outs := Evaluate(context.Background(), p, tasks)
		t.Logf("%-10s tasks %d, first-attempt pass %d (%.2f), declined %d, failures by check %v", mode, rep.Tasks, rep.FirstPass, rep.Rate, rep.Declined, rep.ByCheck)
		for _, o := range outs {
			if o.Pass && !strings.Contains(o.Note, "Written by an agent") {
				t.Fatal("agent change without the label")
			}
			if mode == "correct" && !o.Pass && len(o.Checks) > 0 {
				t.Logf("  correct answer refused: %s: %s", o.Task, o.Checks[len(o.Checks)-1].Detail)
			}
			if mode != "correct" && o.Pass {
				t.Errorf("%s: %s passed: %+v", mode, o.Task, o.Checks)
			}
		}
		if mode == "correct" && rep.FirstPass == 0 {
			t.Fatal("no correct answer passed")
		}
		if mode == "other-file" && rep.ByCheck["S agent diff within scope"] == 0 {
			t.Fatal("scope check missed the second file")
		}
		if mode == "wrong-name" && rep.ByCheck["R re-scan clears the finding, adds none"] == 0 {
			t.Fatal("re-scan missed the wrong group name")
		}
	}
	_ = fmt.Sprint
	_ = os.Remove
}
