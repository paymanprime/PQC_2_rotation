// Package runner is the customer-side runner (S3.4) and its control-plane
// endpoint. The runner connects out only: it long-polls for jobs over
// mutual TLS and posts results. Before any job runs, the runner checks it
// against an allow-list the customer wrote; anything else is refused
// locally and reported as refused. Results are counts and findings, never
// log lines or file contents.
package runner

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

// Allow is the customer's list of what the runner may touch.
type Allow struct {
	Probe []string `json:"probe"` // "*.internal.example.com:443", "10.20.0.0/16:22", "host:*"
	Logs  []string `json:"logs"`  // absolute paths; a trailing "/*" allows the files in a directory
}

// Never reachable, whatever the allow-list says: instance metadata and
// the link-local range, so a job cannot read the host's cloud credentials.
var deny = []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fd00:ec2::/32"), netip.MustParsePrefix("fe80::/10")}

type pattern struct {
	host   string
	prefix netip.Prefix
	isCIDR bool
	port   int // 0: any
}

func parse(p string) (pattern, error) {
	i := strings.LastIndex(p, ":")
	if i < 0 {
		return pattern{}, fmt.Errorf("pattern %q needs a port", p)
	}
	h, port := p[:i], p[i+1:]
	var pt pattern
	if port != "*" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return pattern{}, fmt.Errorf("pattern %q: bad port", p)
		}
		pt.port = n
	}
	h = strings.Trim(h, "[]")
	if strings.Contains(h, "/") {
		pre, err := netip.ParsePrefix(h)
		if err != nil {
			return pattern{}, err
		}
		pt.prefix, pt.isCIDR = pre.Masked(), true
		return pt, nil
	}
	pt.host = strings.ToLower(h)
	return pt, nil
}

// PermitProbe decides whether target (host:port) may be probed, and to
// which addresses: a host name is resolved here and every address checked.
func (a Allow) PermitProbe(target string, resolve func(string) ([]netip.Addr, error)) ([]netip.AddrPort, error) {
	host, ps, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		return nil, err
	}
	host = strings.ToLower(host)
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip.Unmap()}
	} else if addrs, err = resolve(host); err != nil {
		return nil, err
	}
	var out []netip.AddrPort
	for _, ip := range addrs {
		ip = ip.Unmap()
		for _, d := range deny {
			if d.Contains(ip) {
				return nil, fmt.Errorf("%s resolves to %s, which is never probed", target, ip)
			}
		}
		ok := false
		for _, s := range a.Probe {
			p, err := parse(s)
			if err != nil || (p.port != 0 && p.port != port) {
				continue
			}
			switch {
			case p.isCIDR:
				ok = p.prefix.Contains(ip)
			case strings.HasPrefix(p.host, "*."):
				ok = strings.HasSuffix(host, p.host[1:]) && !ip.IsLoopback()
			default:
				ok = p.host == host
			}
			if ok {
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("%s (%s) is not in the allow-list", target, ip)
		}
		out = append(out, netip.AddrPortFrom(ip, uint16(port)))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no address", target)
	}
	return out, nil
}

// PermitLog decides whether a log file may be read.
func (a Allow) PermitLog(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%s: not a clean absolute path", path)
	}
	for _, p := range a.Logs {
		if p == path {
			return nil
		}
		if dir, ok := strings.CutSuffix(p, "/*"); ok && filepath.Dir(path) == dir {
			return nil
		}
	}
	return fmt.Errorf("%s is not in the allow-list", path)
}
