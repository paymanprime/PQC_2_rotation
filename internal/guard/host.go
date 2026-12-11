package guard

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// Reserved top-level names that never reach a public server.
var reservedTLD = map[string]bool{
	"localhost": true, "local": true, "internal": true, "test": true, "invalid": true,
	"example": true, "onion": true, "arpa": true, "alt": true, "home": true, "lan": true,
	"corp": true, "intranet": true, "localdomain": true, "private": true,
}

var (
	ErrEmpty    = errors.New("enter a hostname")
	ErrIP       = errors.New("enter a hostname, not an IP address: the check needs the name a browser would send")
	ErrPort     = errors.New("only port 443 is checked")
	ErrSyntax   = errors.New("that is not a valid public hostname")
	ErrNotASCII = errors.New("internationalised names must be converted to ASCII first")
)

// NormalizeHost turns what a visitor typed ("https://Example.com/path",
// "example.com:443", "example.com.") into a lower-case ASCII hostname, or
// explains why it cannot be checked. Internationalised names are refused
// with a request to enter their ASCII (xn--) form: converting them correctly
// needs the IDNA mapping tables, which the standard library does not export,
// and the service takes no third-party modules.
func NormalizeHost(in string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(in))
	if s == "" {
		return "", ErrEmpty
	}
	if len(s) > 2048 {
		return "", ErrSyntax
	}
	host, port := s, ""
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", ErrSyntax
		}
		host, port = u.Hostname(), u.Port()
	} else {
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			host = s[:i]
		}
		if h, p, err := net.SplitHostPort(host); err == nil {
			host, port = h, p
		}
	}
	if port != "" && port != "443" {
		return "", ErrPort
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if _, err := netip.ParseAddr(host); err == nil {
		return "", ErrIP
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return "", ErrNotASCII
		}
	}
	if len(host) == 0 || len(host) > 253 {
		return "", ErrSyntax
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", ErrSyntax
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", ErrSyntax
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrSyntax
			}
		}
	}
	tld := labels[len(labels)-1]
	if reservedTLD[tld] || strings.Trim(tld, "0123456789") == "" {
		return "", ErrSyntax
	}
	return host, nil
}
