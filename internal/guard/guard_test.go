package guard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "169.254.170.2",
		"172.16.0.1", "172.31.255.255", "192.0.0.170", "192.0.2.1", "192.168.1.1", "198.18.0.1",
		"198.51.100.7", "203.0.113.9", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::1",
		"2001::1", "2001:db8::1", "2002:a00:1::1", "3fff::1", "fc00::1", "fd00:ec2::254",
		"fe80::1", "fec0::1", "ff02::1", "100::1", "5f00::1",
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "151.101.1.69", "2606:4700::6810:84e5", "2a00:1450:4001:80b::200e", "::ffff:1.1.1.1"}
	for _, s := range blocked {
		if Check(netip.MustParseAddr(s)) == nil {
			t.Errorf("%s allowed, want blocked", s)
		}
	}
	for _, s := range allowed {
		if err := Check(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s blocked: %v", s, err)
		}
	}
	if Check(netip.MustParseAddr("fe80::1%eth0")) == nil {
		t.Error("scoped address allowed")
	}
}

func TestDialerRefusesAtConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ap := netip.MustParseAddrPort(ln.Addr().String())

	prod := Policy{Port: ap.Port(), Check: Check}.Dialer(time.Second)
	if _, err := prod.Dial("tcp", ap.String()); err == nil {
		t.Fatal("production policy connected to loopback")
	}
	wrongPort := Policy{Port: 443, Check: func(netip.Addr) error { return nil }}.Dialer(time.Second)
	if _, err := wrongPort.Dial("tcp", ap.String()); err == nil {
		t.Fatal("dialer ignored the port rule")
	}
	permissive := Policy{Port: ap.Port(), Check: func(netip.Addr) error { return nil }}.Dialer(time.Second)
	c, err := permissive.Dial("tcp", ap.String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// rebinder answers with a public address first and a private one after.
type rebinder struct{ n int }

func (r *rebinder) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.n++
	if r.n == 1 {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func TestRebindingCannotReachLoopback(t *testing.T) {
	// The checker resolves once and dials the address it checked, so a second
	// answer is never used; and the dialer re-checks whatever it is given.
	r := &rebinder{}
	ok, _, _ := Resolve(context.Background(), r, Check, "rebind.example.com", 2)
	if len(ok) != 1 || ok[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("first answer: %v", ok)
	}
	ok, refused, _ := Resolve(context.Background(), r, Check, "rebind.example.com", 2)
	if len(ok) != 0 || len(refused) != 1 {
		t.Fatalf("second answer: allowed %v refused %v", ok, refused)
	}
}

type fixed []netip.Addr

func (f fixed) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) { return f, nil }

func TestResolveCaps(t *testing.T) {
	r := fixed{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1"), netip.MustParseAddr("1.1.1.2"),
		netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("2606:4700::1"), netip.MustParseAddr("::ffff:1.1.1.1"),
	}
	ok, refused, _ := Resolve(context.Background(), r, Check, "x.example.com", 2)
	if len(ok) != 3 || len(refused) != 1 {
		t.Fatalf("allowed %v refused %v", ok, refused)
	}
}

func TestNormalizeHost(t *testing.T) {
	good := map[string]string{
		"Example.COM": "example.com", "https://www.example.com/path?q=1": "www.example.com",
		"example.com:443": "example.com", "example.com.": "example.com", "  api.example.co.uk ": "api.example.co.uk",
		"https://example.com:443/": "example.com", "xn--bcher-kva.example": "",
	}
	for in, want := range good {
		got, err := NormalizeHost(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q accepted as %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, want)
		}
	}
	bad := map[string]error{
		"": ErrEmpty, "1.2.3.4": ErrIP, "[::1]": ErrIP, "https://[2001:db8::1]/": ErrIP,
		"example.com:8443": ErrPort, "localhost": ErrSyntax, "printer.local": ErrSyntax,
		"metadata.google.internal": ErrSyntax, "a..b.com": ErrSyntax, "-x.example.com": ErrSyntax,
		"under_score.example.com": ErrSyntax, "*.example.com": ErrSyntax, "bücher.de": ErrNotASCII,
		"example.123": ErrSyntax,
	}
	for in, want := range bad {
		if _, err := NormalizeHost(in); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", in, err, want)
		}
	}
}

func TestExcept(t *testing.T) {
	own := netip.MustParsePrefix("2600:1f18:abc:de00::/56")
	c := Except(Check, own, netip.Prefix{})
	if err := c(netip.MustParseAddr("2600:1f18:abc:de0a::5")); err == nil {
		t.Fatal("own network allowed")
	}
	if err := c(netip.MustParseAddr("2606:4700::1")); err != nil {
		t.Fatalf("public address refused: %v", err)
	}
	if err := c(netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Fatal("base check not applied")
	}
}
