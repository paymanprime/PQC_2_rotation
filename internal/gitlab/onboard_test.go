package gitlab

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestDiscoverAndHooks(t *testing.T) {
	gl, c := setup(t)
	ctx := context.Background()
	gl.AddProject("acme/sub/api", map[string]string{"README.md": "api\n"})
	old := gl.AddProject("acme/old", map[string]string{"README.md": "old\n"})
	old.Archived = true
	gl.AddProject("other/thing", map[string]string{"README.md": "x\n"})

	ps, err := Discover(ctx, c, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 || ps[0].Path != "acme/edge" || ps[1].Path != "acme/sub/api" || ps[0].WebURL == "" || ps[0].DefaultBranch != "main" {
		t.Fatalf("group discovery: %+v", ps)
	}
	// A namespace that is a project, not a group.
	one, err := Discover(ctx, c, "acme/edge")
	if err != nil || len(one) != 1 || one[0].ID != ps[0].ID {
		t.Fatalf("project discovery: %+v %v", one, err)
	}
	if _, err := Discover(ctx, c, "nobody"); !IsStatus(err, http.StatusNotFound) {
		t.Fatalf("unknown namespace: %v", err)
	}

	// The hook is registered once and updated in place afterwards.
	id1, err := EnsureHook(ctx, c, "acme/edge", "https://app.example/gitlab/webhook/x", "secret-1")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := EnsureHook(ctx, c, "1000", "https://app.example/gitlab/webhook/x", "secret-2")
	if err != nil {
		t.Fatal(err)
	}
	hooks := gl.Projects["acme/edge"].Hooks
	if id1 != id2 || len(hooks) != 1 || hooks[0].Token != "secret-2" || !hooks[0].Push || !hooks[0].MR || !hooks[0].VerifyTLS {
		t.Fatalf("hooks %d %d %+v", id1, id2, hooks)
	}
}

func TestTokenExpiry(t *testing.T) {
	gl, c := setup(t)
	ctx := context.Background()
	if exp, _, err := TokenExpiry(ctx, c); err != nil || exp != nil {
		t.Fatalf("no expiry: %v %v", exp, err)
	}
	gl.TokenExpires = "2027-11-30"
	exp, scopes, err := TokenExpiry(ctx, c)
	if err != nil || exp == nil || !exp.Equal(time.Date(2027, 11, 30, 0, 0, 0, 0, time.UTC)) || len(scopes) != 1 {
		t.Fatalf("expiry: %v %v %v", exp, scopes, err)
	}
	gl.TokenRevoked = true
	if _, _, err := TokenExpiry(ctx, c); err == nil {
		t.Fatal("a revoked token was accepted")
	}
}

func TestParseEvent(t *testing.T) {
	push := []byte(`{"object_kind":"push","ref":"refs/heads/main","after":"abc","project":{"id":7,"path_with_namespace":"a/b","default_branch":"main"}}`)
	e, err := ParseEvent(push)
	if err != nil || e.Kind != "push" || e.Project.ID != 7 || e.After != "abc" {
		t.Fatalf("push %+v %v", e, err)
	}
	mr := []byte(`{"object_kind":"merge_request","project":{"id":7},"object_attributes":{"iid":3,"source_branch":"autopilot/c-1","action":"merge","state":"merged","merge_commit_sha":"def"}}`)
	if e, err = ParseEvent(mr); err != nil || e.MR.IID != 3 || e.MR.Action != "merge" || e.MR.MergeCommit != "def" {
		t.Fatalf("mr %+v %v", e, err)
	}
	if e, err = ParseEvent([]byte(`{"object_kind":"note"}`)); err != nil || e.Kind != "note" {
		t.Fatalf("other events are ignored, not refused: %v", err)
	}
	if _, err = ParseEvent([]byte(`{"object_kind":"push","project":{}}`)); err == nil {
		t.Fatal("a push without a project was accepted")
	}
	h := http.Header{}
	if DeliveryID(h) != "" {
		t.Fatal("empty headers gave an id")
	}
	h.Set("X-Gitlab-Event-UUID", "u-1")
	if DeliveryID(h) != "uuid:u-1" {
		t.Fatal(DeliveryID(h))
	}
	h.Set("Webhook-Id", "msg_1")
	if DeliveryID(h) != "wh:msg_1" {
		t.Fatal(DeliveryID(h))
	}
}
