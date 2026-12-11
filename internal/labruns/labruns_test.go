package labruns

import (
	"testing"
	"time"
)

func run(id, server string, finished time.Time, pass bool) Run {
	r := Run{Schema: Schema, ID: id, Template: "kex/sshd@1", Server: server, Where: "sandbox", Tool: "test",
		Started: finished.Add(-time.Minute), Finished: finished}
	for _, n := range Required {
		r.Properties = append(r.Properties, Property{Name: n, Pass: pass || n != "V5", Detail: "x"})
	}
	r.Seal()
	return r
}

func TestRegistry(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	a, b := run("a", "openssh 9.6", t0, false), run("b", "openssh 9.6", t0.Add(time.Hour), true)
	if a.Pass || !b.Pass || !a.Valid() || !b.Valid() {
		t.Fatal("seal")
	}
	g, err := New([]Run{a, b, run("c", "openssh 9.9", t0, true)})
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := g.For("kex/sshd@1", "openssh 9.6"); !ok || r.ID != "b" {
		t.Fatalf("latest run: %+v", r)
	}
	if _, ok := g.For("kex/sshd@1", "openssh 9.4"); ok {
		t.Fatal("a run for a version never run")
	}
	if r, ok := g.ByID("a"); !ok || r.Pass {
		t.Fatal("by id")
	}
	tampered := b
	tampered.Properties = append([]Property(nil), b.Properties...)
	tampered.Properties[1].Pass = false
	if _, err := New([]Run{tampered}); err == nil {
		t.Fatal("a run edited after sealing was accepted")
	}
	forged := a
	forged.Pass = true
	if _, err := New([]Run{forged}); err == nil {
		t.Fatal("a run claiming to pass with a failing property was accepted")
	}
	if _, err := New([]Run{b, b}); err == nil {
		t.Fatal("a run listed twice was accepted")
	}
	short := b
	short.Properties = short.Properties[:4]
	short.Seal()
	if _, err := New([]Run{short}); err == nil {
		t.Fatal("a run without V8 was accepted")
	}
}

// TestEmbedded: the runs shipped with the binary load, and each names a
// template and a version.
func TestEmbedded(t *testing.T) {
	g, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(g.All()) == 0 {
		t.Fatal("no runs embedded")
	}
	for _, r := range g.All() {
		if r.Template == "" || r.Server == "" || len(r.Peers) == 0 || !r.Pass {
			t.Errorf("run %s: %+v", r.ID, r)
		}
		if _, err := files.ReadFile("runs/" + r.ID + ".json"); err != nil {
			t.Errorf("run %s is not in a file named after it", r.ID)
		}
		t.Logf("%s: %s on %s, %d peers, pass=%v", r.ID, r.Template, r.Server, len(r.Peers), r.Pass)
	}
}
