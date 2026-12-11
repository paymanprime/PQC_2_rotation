package awssig

import (
	"encoding/hex"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Presign returns a SigV4 query-signed S3 URL (virtual-hosted style) valid
// for expires. The URL is the only thing the sandbox receives: it can read
// one archive and write one result, and nothing else.
func Presign(c Credentials, method, region, bucket, key string, expires time.Duration, now time.Time) string {
	amz := now.UTC().Format("20060102T150405Z")
	day := amz[:8]
	host := bucket + ".s3." + region + ".amazonaws.com"
	path := "/" + escape(key, false)
	scope := day + "/" + region + "/s3/aws4_request"
	q := url.Values{
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {c.AccessKeyID + "/" + scope},
		"X-Amz-Date":          {amz},
		"X-Amz-Expires":       {strconv.Itoa(int(expires.Seconds()))},
		"X-Amz-SignedHeaders": {"host"},
	}
	if c.SessionToken != "" {
		q.Set("X-Amz-Security-Token", c.SessionToken)
	}
	canonQuery := canonicalQuery(q)
	canon := strings.Join([]string{method, path, canonQuery, "host:" + host + "\n", "host", "UNSIGNED-PAYLOAD"}, "\n")
	toSign := "AWS4-HMAC-SHA256\n" + amz + "\n" + scope + "\n" + hexSHA([]byte(canon))
	k := hmacSHA([]byte("AWS4"+c.SecretAccessKey), day)
	k = hmacSHA(k, region)
	k = hmacSHA(k, "s3")
	k = hmacSHA(k, "aws4_request")
	return "https://" + host + path + "?" + canonQuery + "&X-Amz-Signature=" + hex.EncodeToString(hmacSHA(k, toSign))
}

func canonicalQuery(q url.Values) string {
	var keys []string
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		for _, v := range q[k] {
			parts = append(parts, escape(k, true)+"="+escape(v, true))
		}
	}
	return strings.Join(parts, "&")
}
