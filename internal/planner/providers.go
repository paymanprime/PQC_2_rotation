package planner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Two provider adapters, over plain HTTP: the Anthropic Messages API and
// any API that speaks OpenAI's Chat Completions. The gateway tries them
// in order; each keeps its key to itself and never logs a prompt or an
// answer. An error names the status and the provider's error type only.

// Anthropic calls POST {Base}/v1/messages.
type Anthropic struct {
	Label string // the name in call records, "provider-a"
	Key   string
	Model string
	Base  string // https://api.anthropic.com
	HTTP  *http.Client
}

func (a Anthropic) Name() string { return a.Label }

func (a Anthropic) Complete(ctx context.Context, r Request) (Response, error) {
	body := map[string]any{"model": a.Model, "max_tokens": r.MaxTokens, "system": r.System,
		"messages": []map[string]string{{"role": "user", "content": r.User}}}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			In  int `json:"input_tokens"`
			Out int `json:"output_tokens"`
		} `json:"usage"`
	}
	err := post(ctx, a.HTTP, a.Base+"/v1/messages", map[string]string{"x-api-key": a.Key, "anthropic-version": "2023-06-01"}, body, &out)
	if err != nil {
		return Response{}, err
	}
	var text strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}
	resp := Response{Text: text.String(), InputTokens: out.Usage.In, OutputTokens: out.Usage.Out}
	resp.Refused = out.StopReason == "refusal" || declined(resp.Text)
	return resp, nil
}

// OpenAICompatible calls POST {Base}/v1/chat/completions.
type OpenAICompatible struct {
	Label       string
	Key         string
	Model       string
	Base        string // https://api.openai.com, or another compatible service
	TokensField string // "max_tokens" (default) or "max_completion_tokens"
	HTTP        *http.Client
}

func (o OpenAICompatible) Name() string { return o.Label }

func (o OpenAICompatible) Complete(ctx context.Context, r Request) (Response, error) {
	field := o.TokensField
	if field == "" {
		field = "max_tokens"
	}
	body := map[string]any{"model": o.Model, field: r.MaxTokens,
		"messages": []map[string]string{{"role": "system", "content": r.System}, {"role": "user", "content": r.User}}}
	var out struct {
		Choices []struct {
			Message struct {
				Content *string `json:"content"`
				Refusal *string `json:"refusal"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			In  int `json:"prompt_tokens"`
			Out int `json:"completion_tokens"`
		} `json:"usage"`
	}
	err := post(ctx, o.HTTP, o.Base+"/v1/chat/completions", map[string]string{"Authorization": "Bearer " + o.Key}, body, &out)
	if err != nil {
		return Response{}, err
	}
	if len(out.Choices) == 0 {
		return Response{}, errors.New("no choices in the answer")
	}
	c := out.Choices[0]
	resp := Response{InputTokens: out.Usage.In, OutputTokens: out.Usage.Out}
	if c.Message.Content != nil {
		resp.Text = *c.Message.Content
	}
	resp.Refused = (c.Message.Refusal != nil && *c.Message.Refusal != "") || c.FinishReason == "content_filter" || declined(resp.Text)
	return resp, nil
}

// declined: the prompt asks a model that cannot fix the finding safely to
// reply REFUSE, and an empty answer is no answer.
func declined(text string) bool {
	t := strings.TrimSpace(text)
	return t == "" || strings.EqualFold(strings.Trim(t, ".` "), "REFUSE")
}

// ProviderError is a failed call: the HTTP status and the provider's own
// error type, never the body.
type ProviderError struct {
	Status int
	Type   string
}

func (e *ProviderError) Error() string {
	if e.Type == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("HTTP %d %s", e.Status, e.Type)
}

func post(ctx context.Context, hc *http.Client, u string, headers map[string]string, body, out any) error {
	if hc == nil {
		hc = &http.Client{Timeout: 90 * time.Second}
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		// The URL holds no secret, but the error may quote it: keep the host only.
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("%s: %v", req.URL.Host, ue.Err)
		}
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Type string `json:"type"`
				Code any    `json:"code"`
			} `json:"error"`
		}
		json.Unmarshal(data, &e)
		t := e.Error.Type
		if t == "" && e.Error.Code != nil {
			t = fmt.Sprint(e.Error.Code)
		}
		return &ProviderError{Status: resp.StatusCode, Type: t}
	}
	return json.Unmarshal(data, out)
}

// ParseProvider builds a provider from its configuration: "anthropic:MODEL",
// "anthropic:MODEL@BASE", "openai:MODEL" or "openai:MODEL@BASE", where BASE
// is an https URL without a path. The key comes separately, from Secrets
// Manager through the task definition.
func ParseProvider(label, spec, key string, hc *http.Client) (Provider, error) {
	kind, rest, ok := strings.Cut(spec, ":")
	if !ok || rest == "" {
		return nil, fmt.Errorf("%s: %q: want anthropic:MODEL or openai:MODEL[@BASE]", label, spec)
	}
	model, base, _ := strings.Cut(rest, "@")
	if key == "" {
		return nil, fmt.Errorf("%s: no API key", label)
	}
	if base != "" {
		u, err := url.Parse(base)
		if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
			return nil, fmt.Errorf("%s: base %q: want https://host", label, base)
		}
		base = strings.TrimSuffix(base, "/")
	}
	switch kind {
	case "anthropic":
		if base == "" {
			base = "https://api.anthropic.com"
		}
		return Anthropic{Label: label, Key: key, Model: model, Base: base, HTTP: hc}, nil
	case "openai":
		if base == "" {
			base = "https://api.openai.com"
		}
		return OpenAICompatible{Label: label, Key: key, Model: model, Base: base, HTTP: hc}, nil
	}
	return nil, fmt.Errorf("%s: unknown provider kind %q", label, kind)
}
