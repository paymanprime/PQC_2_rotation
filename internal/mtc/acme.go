package mtc

// ACME delivery of MTCs: the order's certificate URL serves the standalone
// MTC at once; a Link with rel="acme-optional-alternate" points to the
// landmark-relative one, which answers 202 with Retry-After until the next
// landmark exists. The client must not hold up deployment for it.

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const MediaTypeWithProperties = "application/pem-certificate-chain-with-properties"

// ParsePEMWithProperties splits a response into paths: each path starts with
// a CERTIFICATE PROPERTIES block followed by its certificates.
func ParsePEMWithProperties(b []byte) ([]Path, error) {
	var paths []Path
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE PROPERTIES":
			p, err := ParseProperties(blk.Bytes)
			if err != nil {
				return nil, err
			}
			paths = append(paths, Path{Props: p})
		case "CERTIFICATE":
			if len(paths) == 0 {
				paths = append(paths, Path{}) // plain chain, no properties
			}
			paths[len(paths)-1].Chain = append(paths[len(paths)-1].Chain, blk.Bytes)
		default:
			return nil, fmt.Errorf("mtc: unexpected PEM block %q", blk.Type)
		}
	}
	for _, p := range paths {
		if len(p.Chain) == 0 {
			return nil, errors.New("mtc: a path has no certificate")
		}
	}
	return paths, nil
}

// ErrNotYet means the optional alternate is not available; retry at After.
type ErrNotYet struct{ After time.Duration }

func (e ErrNotYet) Error() string { return "mtc: alternate not ready, retry after " + e.After.String() }

var reAlt = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="?acme-optional-alternate"?`)

// Fetch downloads a certificate URL (ACME POST-as-GET is the caller's job;
// get performs the request) and returns its paths and any optional
// alternates.
func Fetch(ctx context.Context, get func(ctx context.Context, url string, accept string) (*http.Response, error), url string) ([]Path, []string, error) {
	resp, err := get(ctx, url, MediaTypeWithProperties)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusAccepted {
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		if secs <= 0 {
			secs = 3600
		}
		return nil, nil, ErrNotYet{time.Duration(secs) * time.Second}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("mtc: certificate URL %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	paths, err := ParsePEMWithProperties(body)
	if err != nil {
		return nil, nil, err
	}
	var alts []string
	for _, l := range resp.Header.Values("Link") {
		for _, m := range reAlt.FindAllStringSubmatch(l, -1) {
			alts = append(alts, m[1])
		}
	}
	return paths, alts, nil
}
