package planner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeAPI answers like a provider, and keeps every request body so a test
// can see what left the gateway.
type fakeAPI struct {
	mu     sync.Mutex
	bodies []string
	answer func(w http.ResponseWriter, r *http.Request, body map[string]any)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.bodies = append(f.bodies, string(b))
	f.mu.Unlock()
	var m map[string]any
	json.Unmarshal(b, &m)
	f.answer(w, r, m)
}

func TestProviders(t *testing.T) {
	anth := &fakeAPI{answer: func(w http.ResponseWriter, r *http.Request, m map[string]any) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "ka" || r.Header.Get("anthropic-version") != "2023-06-01" {
			w.WriteHeader(401)
			w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"bad key"}}`))
			return
		}
		msgs, _ := m["messages"].([]any)
		user := msgs[0].(map[string]any)["content"].(string)
		switch {
		case strings.Contains(user, "busy"):
			w.WriteHeader(529)
			w.Write([]byte(`{"type":"error","error":{"type":"overloaded_error","message":"` + user + `"}}`))
		case strings.Contains(user, "refuse"):
			json.NewEncoder(w).Encode(map[string]any{"content": []any{}, "stop_reason": "refusal", "usage": map[string]int{"input_tokens": 10, "output_tokens": 0}})
		default:
			json.NewEncoder(w).Encode(map[string]any{"content": []any{map[string]string{"type": "text", "text": "--- a/x\n+++ b/x\n"}},
				"stop_reason": "end_turn", "usage": map[string]int{"input_tokens": 120, "output_tokens": 9}})
		}
	}}
	oai := &fakeAPI{answer: func(w http.ResponseWriter, r *http.Request, m map[string]any) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer kb" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"type":"invalid_request_error","code":"invalid_api_key"}}`))
			return
		}
		msgs, _ := m["messages"].([]any)
		if len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" || m["max_tokens"] == nil {
			w.WriteHeader(400)
			return
		}
		user := msgs[1].(map[string]any)["content"].(string)
		msg := map[string]any{"content": "--- a/y\n+++ b/y\n", "refusal": nil}
		finish := "stop"
		switch {
		case strings.Contains(user, "refuse"):
			msg = map[string]any{"content": nil, "refusal": "I can't help with that."}
		case strings.Contains(user, "filter"):
			finish = "content_filter"
		case strings.Contains(user, "REFUSE please"):
			msg["content"] = "REFUSE"
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": msg, "finish_reason": finish}},
			"usage": map[string]int{"prompt_tokens": 80, "completion_tokens": 7}})
	}}
	sa, sb := httptest.NewTLSServer(anth), httptest.NewTLSServer(oai)
	defer sa.Close()
	defer sb.Close()
	a, err := ParseProvider("provider-a", "anthropic:model-a@"+sa.URL, "ka", sa.Client())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseProvider("provider-b", "openai:model-b@"+sb.URL, "kb", sb.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, c := range []struct {
		p       Provider
		user    string
		text    string
		refused bool
		err     string
	}{
		{a, "fix it", "--- a/x", false, ""},
		{a, "please refuse", "", true, ""},
		{a, "busy now", "", false, "HTTP 529 overloaded_error"},
		{b, "fix it", "--- a/y", false, ""},
		{b, "please refuse", "", true, ""},
		{b, "filter me", "--- a/y", true, ""},
		{b, "REFUSE please", "REFUSE", true, ""},
	} {
		r, err := c.p.Complete(ctx, Request{System: "sys", User: c.user, MaxTokens: 50})
		if c.err != "" {
			var pe *ProviderError
			if !errors.As(err, &pe) || err.Error() != c.err || strings.Contains(err.Error(), c.user) {
				t.Errorf("%s %q: error %v, want %s and no prompt text", c.p.Name(), c.user, err, c.err)
			}
			continue
		}
		if err != nil || !strings.HasPrefix(r.Text, c.text) || r.Refused != c.refused || r.InputTokens == 0 && !c.refused {
			t.Errorf("%s %q: %+v %v", c.p.Name(), c.user, r, err)
		}
	}
	bad, _ := ParseProvider("provider-a", "anthropic:m@"+sa.URL, "wrong", sa.Client())
	if _, err := bad.Complete(ctx, Request{User: "x", MaxTokens: 1}); err == nil || err.Error() != "HTTP 401 authentication_error" {
		t.Errorf("bad key: %v", err)
	}

	// Through the gateway: the first provider fails, the second answers,
	// and a secret in the file never reaches either.
	secret := "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----"
	g := &Gateway{Providers: []Provider{a, b}}
	ans, who, err := g.Ask(ctx, PlanPrompt, map[string]string{"finding": "busy", "path": "k.pem", "content": secret}, 100)
	if err != nil || who != "provider-b" || !strings.HasPrefix(ans, "--- a/y") {
		t.Fatalf("gateway: %q %q %v", ans, who, err)
	}
	for _, body := range append(anth.bodies, oai.bodies...) {
		if strings.Contains(body, "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8") {
			t.Fatal("a secret reached a provider")
		}
	}
	for _, c := range g.Calls {
		t.Logf("call: %s", c)
	}
	if g.Calls[0].Error == "" || g.Calls[0].Redactions == 0 || g.Calls[1].Error != "" {
		t.Fatalf("calls %+v", g.Calls)
	}

	for _, spec := range []string{"anthropic", "anthropic:", "gemini:x", "openai:m@http://h", "openai:m@https://h/v1", "openai:m@https://u:p@h"} {
		if _, err := ParseProvider("p", spec, "k", nil); err == nil {
			t.Errorf("spec %q accepted", spec)
		}
	}
	if _, err := ParseProvider("p", "openai:m", "", nil); err == nil {
		t.Error("no key accepted")
	}
}
