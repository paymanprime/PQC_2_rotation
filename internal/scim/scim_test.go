package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type harness struct {
	t           *testing.T
	h           *Handler
	m           *Memory
	deactivated []string
}

func newHarness(t *testing.T) *harness {
	x := &harness{t: t}
	x.m = NewMemory(map[string]string{"tok-acme": "t-acme", "tok-other": "t-other"})
	x.m.OnDeactivated = func(tenant, id string) { x.deactivated = append(x.deactivated, tenant+"/"+id) }
	x.m.RolesFor = func(g []string) string {
		for _, n := range g {
			if n == "autopilot-admins" {
				return "admin"
			}
		}
		return "viewer"
	}
	x.h = &Handler{Backend: x.m}
	return x
}

func (x *harness) do(tok, method, path, body string, hdr ...string) (int, map[string]any) {
	r := httptest.NewRequest(method, "/scim/v2"+path, strings.NewReader(body))
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	x.h.ServeHTTP(w, r)
	var m map[string]any
	json.Unmarshal(w.Body.Bytes(), &m)
	return w.Code, m
}

func (x *harness) active(id string) bool {
	_, m := x.do("tok-acme", "GET", "/Users/"+id, "")
	return m["active"] == true
}

func TestProvisioning(t *testing.T) {
	x := newHarness(t)
	code, u := x.do("tok-acme", "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice@acme.example","active":true,"emails":[{"value":"alice@acme.example","primary":true}]}`)
	if code != 201 {
		t.Fatal(code, u)
	}
	alice := u["id"].(string)
	if c, _ := x.do("tok-acme", "POST", "/Users", `{"userName":"ALICE@acme.example"}`); c != 409 {
		t.Fatal("duplicate userName (case-insensitive) accepted", c)
	}
	if _, l := x.do("tok-acme", "GET", "/Users?filter="+urlq(`userName eq "alice@acme.example"`), ""); l["totalResults"].(float64) != 1 {
		t.Fatal("filter", l)
	}
	if c, _ := x.do("tok-acme", "GET", "/Users?filter="+urlq(`name.givenName sw "A"`), ""); c != 400 {
		t.Fatal("unsupported filter not refused")
	}
	if c, _ := x.do("", "GET", "/Users", ""); c != 401 {
		t.Fatal("no token")
	}
	if c, _ := x.do("tok-wrong", "GET", "/Users", ""); c != 401 {
		t.Fatal("wrong token")
	}
	if _, l := x.do("tok-other", "GET", "/Users", ""); l["totalResults"].(float64) != 0 {
		t.Fatal("another tenant sees the user")
	}

	// Deactivation, as each provider sends it.
	type step struct {
		who, body  string
		wantActive bool
	}
	steps := []step{
		{"Okta: replace without path", `{"schemas":["` + SchemaPatch + `"],"Operations":[{"op":"replace","value":{"active":false}}]}`, false},
		{"reactivate (PUT)", "", true},
		{"Entra default: \"Replace\", string \"False\"", `{"schemas":["` + SchemaPatch + `"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}`, false},
		{"Entra default: string \"True\"", `{"schemas":["` + SchemaPatch + `"],"Operations":[{"op":"Replace","path":"active","value":"True"}]}`, true},
		{"Entra with aadOptscim062020: boolean false", `{"schemas":["` + SchemaPatch + `"],"Operations":[{"op":"replace","path":"active","value":false}]}`, false},
	}
	for _, s := range steps {
		var code int
		if s.body == "" {
			code, _ = x.do("tok-acme", "PUT", "/Users/"+alice, `{"userName":"alice@acme.example","active":true}`)
		} else {
			code, _ = x.do("tok-acme", "PATCH", "/Users/"+alice, s.body)
		}
		if code != 200 || x.active(alice) != s.wantActive {
			t.Fatalf("%s: code %d, active %v", s.who, code, x.active(alice))
		}
		t.Logf("%-46s -> active=%v", s.who, s.wantActive)
	}
	if len(x.deactivated) != 3 {
		t.Fatalf("sessions ended %d times, want 3", len(x.deactivated))
	}
	// A bad value anywhere leaves the user untouched (all or nothing).
	x.do("tok-acme", "PUT", "/Users/"+alice, `{"userName":"alice@acme.example","active":true}`)
	code, _ = x.do("tok-acme", "PATCH", "/Users/"+alice, `{"Operations":[{"op":"replace","path":"externalId","value":"x1"},{"op":"replace","path":"active","value":"maybe"}]}`)
	_, now := x.do("tok-acme", "GET", "/Users/"+alice, "")
	if code != 400 || now["externalId"] != nil || now["active"] != true {
		t.Fatalf("partial patch applied: %d %v", code, now)
	}
	if c, _ := x.do("tok-acme", "PATCH", "/Users/"+alice, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, "If-Match", `W/"1"`); c != 412 {
		t.Fatal("stale If-Match accepted", c)
	}

	// Groups decide the role; both providers' removal shapes work.
	_, b := x.do("tok-acme", "POST", "/Users", `{"userName":"bob@acme.example"}`)
	bob := b["id"].(string)
	_, g := x.do("tok-acme", "POST", "/Groups", `{"displayName":"autopilot-admins","members":[{"value":"`+alice+`"},{"value":"`+bob+`"}]}`)
	gid := g["id"].(string)
	if x.m.Role("t-acme", alice) != "admin" || x.m.Role("t-acme", bob) != "admin" {
		t.Fatal("group role")
	}
	if c, _ := x.do("tok-acme", "PATCH", "/Groups/"+gid, `{"Operations":[{"op":"Remove","path":"members","value":[{"value":"`+alice+`"}]}]}`); c != 204 {
		t.Fatal("Entra member removal", c)
	}
	if c, _ := x.do("tok-acme", "PATCH", "/Groups/"+gid, `{"Operations":[{"op":"remove","path":"members[value eq \"`+bob+`\"]"}]}`); c != 204 {
		t.Fatal("Okta member removal", c)
	}
	if x.m.Role("t-acme", alice) != "viewer" || x.m.Role("t-acme", bob) != "viewer" {
		t.Fatal("roles not removed")
	}
	if c, _ := x.do("tok-acme", "DELETE", "/Users/"+bob, ""); c != 204 || len(x.deactivated) != 4 {
		t.Fatal("delete")
	}
	t.Logf("groups: Entra and Okta member removals both applied; delete ended the session (%d session revocations in all)", len(x.deactivated))
	// Providers look a group up before creating it, and page through users.
	if _, l := x.do("tok-acme", "GET", "/Groups?filter="+urlq(`displayName eq "autopilot-admins"`), ""); l["totalResults"].(float64) != 1 {
		t.Fatal("group filter", l)
	}
	for i := 0; i < 5; i++ {
		x.do("tok-acme", "POST", "/Users", `{"userName":"u`+string(rune('a'+i))+`@acme.example"}`)
	}
	_, l := x.do("tok-acme", "GET", "/Users?startIndex=3&count=2", "")
	if l["totalResults"].(float64) != 6 || len(l["Resources"].([]any)) != 2 || l["startIndex"].(float64) != 3 {
		t.Fatal("paging", l)
	}
	// A request that fails part-way changes nothing: a PATCH whose second
	// operation is not supported leaves the group as it was.
	_, g2 := x.do("tok-acme", "GET", "/Groups/"+gid, "")
	if c, _ := x.do("tok-acme", "PATCH", "/Groups/"+gid, `{"Operations":[{"op":"replace","path":"displayName","value":"renamed"},{"op":"move","path":"members"}]}`); c != 400 {
		t.Fatal("bad group patch", c)
	}
	if _, g3 := x.do("tok-acme", "GET", "/Groups/"+gid, ""); g3["displayName"] != g2["displayName"] {
		t.Fatal("partial group patch applied")
	}
}

// TestAuditEvents: every change the provider makes is an audit event.
func TestAuditEvents(t *testing.T) {
	x := newHarness(t)
	_, u := x.do("tok-acme", "POST", "/Users", `{"userName":"carol@acme.example"}`)
	id := u["id"].(string)
	x.do("tok-acme", "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`)
	x.do("tok-acme", "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":true}]}`)
	x.do("tok-acme", "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":"maybe"}]}`) // refused: no event
	x.do("tok-acme", "DELETE", "/Users/"+id, "")
	want := "t-acme scim.user_created carol@acme.example|t-acme scim.user_deactivated carol@acme.example|t-acme scim.user_reactivated carol@acme.example|t-acme scim.user_deleted carol@acme.example"
	if got := strings.Join(x.m.Events, "|"); got != want {
		t.Fatalf("events:\n%s\nwant\n%s", got, want)
	}
}

func urlq(s string) string { return strings.NewReplacer(" ", "%20", `"`, "%22").Replace(s) }

func FuzzPatch(f *testing.F) {
	f.Add(`{"Operations":[{"op":"Replace","path":"active","value":"False"}]}`)
	f.Fuzz(func(t *testing.T, body string) {
		x := newHarness(t)
		_, u := x.do("tok-acme", "POST", "/Users", `{"userName":"a@b"}`)
		id := u["id"].(string)
		r := httptest.NewRequest("PATCH", "/scim/v2/Users/"+id, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok-acme")
		w := httptest.NewRecorder()
		_, before := x.do("tok-acme", "GET", "/Users/"+id, "")
		x.h.ServeHTTP(w, r)
		if w.Code != 200 && w.Code != 400 && w.Code != 409 {
			t.Fatalf("status %d", w.Code)
		}
		_, after := x.do("tok-acme", "GET", "/Users/"+id, "")
		if w.Code != 200 && fmt.Sprint(before) != fmt.Sprint(after) {
			t.Fatalf("a refused PATCH changed the user: %v -> %v", before, after)
		}
		_ = http.StatusOK
	})
}
