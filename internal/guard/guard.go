// Package guard decides which addresses the public probe may connect to.
// The self-check connects wherever a visitor asks, so without this it would
// be a server-side request forgery tool aimed at our own network.
package guard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Blocked lists every range that is not ordinary public unicast: the IANA
// IPv4 and IPv6 special-purpose registries, plus ranges that embed IPv4
// addresses (NAT64, 6to4, Teredo) and so could reach a private IPv4 host.
var Blocked = mustPrefixes(
	// IPv4
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
	"192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	// IPv6
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	"2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20",
	"5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Check returns an error if a may not be probed.
func Check(a netip.Addr) error {
	if !a.IsValid() {
		return fmt.Errorf("blocked: invalid address")
	}
	if a.Zone() != "" {
		return fmt.Errorf("blocked: scoped address %s", a)
	}
	a = a.Unmap() // ::ffff:10.0.0.1 is 10.0.0.1
	if !a.IsGlobalUnicast() {
		return fmt.Errorf("blocked: %s is not global unicast", a)
	}
	for _, p := range Blocked {
		if p.Contains(a) {
			return fmt.Errorf("blocked: %s is in %s", a, p)
		}
	}
	return nil
}

// Policy is what the dialer enforces on every connection attempt.
// Except returns a check that refuses the given prefixes as well as
// everything check refuses: the service's own network, whose IPv6
// addresses are global unicast and would otherwise pass.
func Except(check func(netip.Addr) error, own ...netip.Prefix) func(netip.Addr) error {
	return func(a netip.Addr) error {
		for _, p := range own {
			if p.IsValid() && p.Contains(a.Unmap()) {
				return fmt.Errorf("blocked: %s is in this service's own network", a)
			}
		}
		return check(a)
	}
}

type Policy struct {
	Port  uint16                 // the only port allowed (443 in production)
	Check func(netip.Addr) error // address check (Check in production)
}

// Dialer returns a dialer that refuses, at connect time, any address or port
// the policy does not allow. Checking in Control, after name resolution and
// immediately before connect, closes the DNS-rebinding gap between checking
// an address and using it.
func (p Policy) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("blocked: %w", err)
			}
			if ap.Port() != p.Port {
				return fmt.Errorf("blocked: port %d", ap.Port())
			}
			return p.Check(ap.Addr())
		},
	}
}

// Resolver is the part of *net.Resolver the checker uses.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Resolve looks up host and returns at most perFamily allowed addresses of
// each family, IPv4 first, and the addresses it refused.
func Resolve(ctx context.Context, r Resolver, check func(netip.Addr) error, host string, perFamily int) (allowed, refused []netip.Addr, err error) {
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, nil, err
	}
	var v4, v6 []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if seen[a] {
			continue
		}
		seen[a] = true
		if check(a) != nil {
			refused = append(refused, a)
			continue
		}
		if a.Is4() && len(v4) < perFamily {
			v4 = append(v4, a)
		} else if a.Is6() && len(v6) < perFamily {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...), refused, nil
}
