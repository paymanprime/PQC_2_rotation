// Package sesmail sends e-mail through the Amazon SES v2 API, signing the
// request itself (internal/awssig), so the alerts service needs no SDK. The
// task role allows sending only from the configured address.
package sesmail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/alerts"
	"github.com/paymanprime/rotation_pqc/internal/awssig"
)

type Mailer struct {
	Creds     awssig.Provider
	Region    string // us-east-1
	From      string // alerts@check.example.com
	ConfigSet string // suppresses addresses after bounces and complaints
	HTTP      *http.Client
	Endpoint  string // https://email.<region>.amazonaws.com; tests point it elsewhere
	Now       func() time.Time
}

// Error is a refusal from SES. It carries the HTTP status and SES's error
// code, never the message text, which can include the recipient's address.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string { return fmt.Sprintf("ses: HTTP %d %s", e.Status, e.Code) }

// Permanent reports whether retrying cannot help: the message or the
// address was rejected, as opposed to throttling or a server error.
func (e *Error) Permanent() bool {
	return e.Status >= 400 && e.Status < 500 && e.Status != 429 && e.Code != "TooManyRequestsException" && e.Code != "LimitExceededException"
}

type content struct {
	Data    string
	Charset string
}

type header struct{ Name, Value string }

func (m Mailer) Send(ctx context.Context, msg alerts.Message) error {
	var headers []header
	if msg.Unsubscribe != "" {
		// RFC 2369 and RFC 8058: the order matters to some providers.
		headers = []header{{"List-Unsubscribe", "<" + msg.Unsubscribe + ">"}, {"List-Unsubscribe-Post", "List-Unsubscribe=One-Click"}}
	}
	simple := map[string]any{
		"Subject": content{msg.Subject, "UTF-8"},
		"Body":    map[string]any{"Text": content{msg.Body, "UTF-8"}},
	}
	if len(headers) > 0 {
		simple["Headers"] = headers
	}
	body, err := json.Marshal(map[string]any{
		"FromEmailAddress":     m.From,
		"Destination":          map[string]any{"ToAddresses": []string{msg.To}},
		"ConfigurationSetName": m.ConfigSet,
		"Content":              map[string]any{"Simple": simple},
	})
	if err != nil {
		return err
	}
	creds, err := m.Creds.Get(ctx)
	if err != nil {
		return err
	}
	endpoint := m.Endpoint
	if endpoint == "" {
		endpoint = "https://email." + m.Region + ".amazonaws.com"
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(endpoint, "/")+"/v2/email/outbound-emails", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	awssig.Sign(req, body, creds, m.Region, "ses", now())
	client := m.HTTP
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil
	}
	// SES v2 names the error in the x-amzn-ErrorType header, and in the
	// body's "__type" or "code" for some errors.
	code := strings.SplitN(resp.Header.Get("X-Amzn-Errortype"), ":", 2)[0]
	if code == "" {
		var e struct {
			Type string `json:"__type"`
			Code string `json:"code"`
		}
		json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
		code = e.Type + e.Code
	}
	return &Error{Status: resp.StatusCode, Code: code}
}
