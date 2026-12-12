package ghapp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Delivery is one attempt to deliver one of the App's webhook events, as
// GET /app/hook/deliveries lists it. A redelivery is a new attempt with the
// same GUID.
type Delivery struct {
	ID             int64     `json:"id"`
	GUID           string    `json:"guid"`
	DeliveredAt    time.Time `json:"delivered_at"`
	Redelivery     bool      `json:"redelivery"`
	StatusCode     int       `json:"status_code"`
	Event          string    `json:"event"`
	Action         string    `json:"action"`
	InstallationID int64     `json:"installation_id"`
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// Deliveries lists the App's recent deliveries, newest first, following
// the cursor in the Link header, until max are read or one is older than
// since. It needs the App client (JWT).
func Deliveries(ctx context.Context, c *Client, since time.Time, max int) ([]Delivery, error) {
	var out []Delivery
	path := "/app/hook/deliveries?per_page=100"
	for path != "" && len(out) < max {
		resp, err := c.send(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return nil, &APIError{Status: resp.StatusCode, Method: "GET", Path: path}
		}
		var page []Delivery
		if err := json.Unmarshal(data, &page); err != nil {
			return nil, err
		}
		for _, d := range page {
			if d.DeliveredAt.Before(since) {
				return out, nil
			}
			out = append(out, d)
		}
		path = ""
		if m := nextLink.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
			if u, err := url.Parse(m[1]); err == nil {
				// Relative to the API base, which has a path of its own
				// on GitHub Enterprise Server (/api/v3).
				b, _ := url.Parse(c.Base)
				path = strings.TrimPrefix(u.Path, strings.TrimSuffix(b.Path, "/")) + "?" + u.RawQuery
			}
		}
		if len(page) == 0 {
			break
		}
	}
	return out, nil
}

// Redeliver asks GitHub to deliver an attempt's event again.
func Redeliver(ctx context.Context, c *Client, id int64) error {
	return c.Do(ctx, http.MethodPost, fmt.Sprintf("/app/hook/deliveries/%d/attempts", id), nil, nil)
}

// FailedFor picks, for one installation, the events none of whose attempts
// succeeded, and returns the newest attempt of each: the ones to redeliver.
func FailedFor(ds []Delivery, installation int64) []Delivery {
	ok := map[string]bool{}
	for _, d := range ds {
		if d.StatusCode >= 200 && d.StatusCode < 300 {
			ok[d.GUID] = true
		}
	}
	seen := map[string]bool{}
	var out []Delivery
	for _, d := range ds { // newest first
		if d.InstallationID != installation || ok[d.GUID] || seen[d.GUID] {
			continue
		}
		seen[d.GUID] = true
		out = append(out, d)
	}
	return out
}
