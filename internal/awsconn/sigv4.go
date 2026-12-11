// Package awsconn is the read-only AWS connector: it assumes the role a
// customer created for us (with an external identifier unique to the
// tenant) and lists ACM certificates, load-balancer listeners and
// CloudFront distributions. It uses only the standard library: requests are
// signed with Signature Version 4 here, and the signer is checked against
// vectors produced by botocore.
package awsconn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expires         time.Time
}

func hmacSHA(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

func hexSHA(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// escape is RFC 3986 percent-encoding as SigV4 requires: everything but
// unreserved characters.
func escape(s string, slash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || (c == '/' && !slash) {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

// unsigned headers, as botocore leaves them out.
var unsigned = map[string]bool{"user-agent": true, "expect": true, "x-amzn-trace-id": true, "authorization": true}

// Sign adds X-Amz-Date, X-Amz-Security-Token (for temporary credentials)
// and Authorization to req. body is the request payload.
func Sign(req *http.Request, body []byte, c Credentials, region, service string, now time.Time) {
	amz := now.UTC().Format("20060102T150405Z")
	day := amz[:8]
	req.Header.Set("X-Amz-Date", amz)
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	// Canonical headers: lower-case names, values trimmed with runs of
	// spaces collapsed, sorted by name.
	hs := map[string]string{"host": host}
	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if unsigned[lk] {
			continue
		}
		var vals []string
		for _, v := range vs {
			vals = append(vals, strings.Join(strings.Fields(v), " "))
		}
		hs[lk] = strings.Join(vals, ",")
	}
	names := make([]string, 0, len(hs))
	for k := range hs {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + hs[k] + "\n")
	}
	signed := strings.Join(names, ";")
	// Canonical query: keys and values encoded, sorted by key then value.
	q := req.URL.Query()
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, kv{escape(k, true), escape(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var qs []string
	for _, p := range pairs {
		qs = append(qs, p.k+"="+p.v)
	}
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u, err := url.PathUnescape(path); err == nil {
		path = escape(u, false)
	}
	canon := strings.Join([]string{req.Method, path, strings.Join(qs, "&"), canonHeaders.String(), signed, hexSHA(body)}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amz + "\n" + scope + "\n" + hexSHA([]byte(canon))
	k := hmacSHA([]byte("AWS4"+c.SecretAccessKey), day)
	k = hmacSHA(k, region)
	k = hmacSHA(k, service)
	k = hmacSHA(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA(k, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKeyID+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

func sortStrings(s []string) { sort.Strings(s) }
