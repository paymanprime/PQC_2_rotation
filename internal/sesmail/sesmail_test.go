package sesmail

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/awssig"
)

func TestSend(t *testing.T) {
	var got struct {
		FromEmailAddress     string
		ConfigurationSetName string
		Destination          struct{ ToAddresses []string }
		Content              struct {
			Simple struct {
				Subject struct{ Data string }
				Body    struct {
					Text struct{ Data, Charset string }
				}
				Headers []struct{ Name, Value string }
			}
		}
	}
	var auth, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Error(err)
		}
		if strings.Contains(r.URL.Query().Get("to"), "refuse") || strings.Contains(string(b), "refuse@") {
			w.Header().Set("X-Amzn-Errortype", "MessageRejected:http://internal.amazon.com/coral/com.amazon.ses/")
			w.WriteHeader(400)
			w.Write([]byte(`{"message":"Email address is not verified: refuse@b.example"}`))
			return
		}
		w.Write([]byte(`{"MessageId":"0100"}`))
	}))
	defer srv.Close()
	m := Mailer{Creds: awssig.Static{AccessKeyID: "AKID", SecretAccessKey: "s"}, Region: "us-east-1", From: "alerts@check.example.com",
		ConfigSet: "selfcheck", HTTP: srv.Client(), Endpoint: srv.URL}
	err := m.Send(context.Background(), alerts.Message{To: "ops@b.example", Subject: "S", Body: "B\n", Unsubscribe: "https://check.example.com/unsubscribe?t=x"})
	if err != nil {
		t.Fatal(err)
	}
	s := got.Content.Simple
	if path != "/v2/email/outbound-emails" || !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKID/") || !strings.Contains(auth, "/us-east-1/ses/aws4_request") ||
		got.FromEmailAddress != "alerts@check.example.com" || got.ConfigurationSetName != "selfcheck" || got.Destination.ToAddresses[0] != "ops@b.example" ||
		s.Subject.Data != "S" || s.Body.Text.Data != "B\n" || s.Body.Text.Charset != "UTF-8" {
		t.Fatalf("request: %s %s %+v", path, auth, got)
	}
	if len(s.Headers) != 2 || s.Headers[0].Name != "List-Unsubscribe" || s.Headers[0].Value != "<https://check.example.com/unsubscribe?t=x>" ||
		s.Headers[1].Value != "List-Unsubscribe=One-Click" {
		t.Fatalf("headers: %+v", s.Headers)
	}
	err = m.Send(context.Background(), alerts.Message{To: "refuse@b.example", Subject: "S", Body: "B"})
	var se *Error
	if !errors.As(err, &se) || se.Status != 400 || se.Code != "MessageRejected" || !se.Permanent() {
		t.Fatalf("refusal: %v", err)
	}
	if strings.Contains(err.Error(), "refuse@") {
		t.Fatalf("error repeats the address: %v", err)
	}
	if (&Error{Status: 429, Code: "TooManyRequestsException"}).Permanent() || (&Error{Status: 500}).Permanent() {
		t.Fatal("throttling or a server error treated as permanent")
	}
}
