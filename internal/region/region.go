// Package region keeps each tenant's data in the region it chose (S5.6).
// Each region is a full, separate deployment: its own database, buckets,
// keys and workers. Nothing customer-specific crosses between them, with
// one exception the design cannot avoid: GitHub and GitLab.com send a
// product's webhooks to a single URL. The receiving region looks up the
// installation's region in a directory that holds only installation IDs
// and region names, and forwards an event for another region unread and
// unstored, byte for byte, where it is verified again.
package region

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type Region string

const (
	US Region = "us"
	EU Region = "eu"
)

// cellRe is what a deployment may be called: a shared region, or from
// Stage 6 a dedicated cell, ded-NAME, which is a deployment of its own for
// one customer and is routed to exactly like a region.
var cellRe = regexp.MustCompile(`^(us|eu|ded-[a-z0-9][a-z0-9-]{1,23})$`)

// Valid reports whether r names a shared region or a dedicated cell.
func Valid(r string) bool { return cellRe.MatchString(r) }

// Dedicated reports whether r is a dedicated cell: one customer's own
// deployment, with its own GitHub App, which no other customer is offered.
func (r Region) Dedicated() bool { return strings.HasPrefix(string(r), "ded-") }

// Deployment describes the region this process runs in.
type Deployment struct {
	Here  Region
	Hosts map[Region]string // region -> https://eu.app.example
}

// TenantRegion resolves the signed-in tenant's region (from the session,
// which each region issues for its own tenants only).
type TenantRegion func(r *http.Request) (Region, bool)

// Guard serves a request only in the tenant's own region. A browser is
// sent to the right host; an API client gets 421 Misdirected Request, so a
// misconfigured client fails loudly instead of reading the wrong region.
func (d Deployment) Guard(lookup TenantRegion, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reg, ok := lookup(r)
		if !ok || reg == d.Here {
			next.ServeHTTP(w, r)
			return
		}
		host, known := d.Hosts[reg]
		if !known {
			http.Error(w, "unknown region", http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodGet && r.Header.Get("Accept") != "application/json" {
			http.Redirect(w, r, host+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Location", host+r.URL.RequestURI())
		http.Error(w, fmt.Sprintf("this tenant's data is in region %s", reg), http.StatusMisdirectedRequest)
	})
}

// Directory maps an installation (GitHub installation ID or GitLab
// connection ID) to its region. It holds nothing else. It returns
// ErrUnknown for an installation it has never seen; any other error means
// the directory could not be read.
type Directory func(ctx context.Context, installation string) (Region, error)

var ErrUnknown = errors.New("region: installation not in the directory")

// Forwarder sits in front of the webhook receiver in every region.
type Forwarder struct {
	Deployment
	Dir          Directory
	Installation func(header http.Header, body []byte) (string, error) // reads only the installation ID
	Local        http.Handler                                          // this region's receiver
	Client       *http.Client
	Path         string // the receiver's path in every region, e.g. /webhooks/github
	// HoldUnknown refuses (503) an event for an installation the directory
	// does not know yet, instead of handling it here. With more than one
	// region, a new installation's first events arrive before the setup
	// callback has recorded its region; handling them here would store an
	// EU customer's data in the US. The region that records the
	// installation then asks GitHub to redeliver the failed deliveries.
	HoldUnknown bool
}

func (f Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 25<<20))
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	inst, err := f.Installation(r.Header, body)
	if err != nil {
		http.Error(w, "no installation", http.StatusBadRequest)
		return
	}
	reg, err := f.Dir(r.Context(), inst)
	forwarded := r.Header.Get("X-Autopilot-Forwarded-From") != ""
	switch {
	case err != nil && !errors.Is(err, ErrUnknown):
		// The directory could not be read: guessing "here" could put
		// another region's data in this one. The sender redelivers.
		http.Error(w, "region directory unavailable", http.StatusServiceUnavailable)
		return
	case errors.Is(err, ErrUnknown) && f.HoldUnknown && !forwarded:
		http.Error(w, "installation not yet assigned to a region", http.StatusServiceUnavailable)
		return
	}
	// A forwarded event is never forwarded again, so two regions whose
	// directories disagree cannot bounce an event between them.
	if err != nil || reg == f.Here || forwarded {
		// Local installations (and, in a single region, new ones) are
		// handled here; the receiver verifies the signature first.
		r.Body = io.NopCloser(bytes.NewReader(body))
		f.Local.ServeHTTP(w, r)
		return
	}
	host, ok := f.Hosts[reg]
	if !ok {
		http.Error(w, "unknown region", http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	out, _ := http.NewRequestWithContext(ctx, http.MethodPost, host+f.Path, bytes.NewReader(body))
	for k, vs := range r.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Host", "Content-Length", "Connection":
			continue
		}
		out.Header[k] = vs
	}
	out.Header.Set("X-Autopilot-Forwarded-From", string(f.Here))
	resp, err := f.Client.Do(out)
	if err != nil {
		http.Error(w, "forward failed", http.StatusBadGateway) // the sender retries
		return
	}
	resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
