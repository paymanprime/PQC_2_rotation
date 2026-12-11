package check

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/limit"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

var deadline = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

type pki struct {
	store *chain.Store
	cert  tls.Certificate
}

// newPKI builds root(P-384) -> issuing CA (issuerCurve) -> leaf(P-256) for host.
func newPKI(t testing.TB, host string, issuerCurve elliptic.Curve) pki {
	t.Helper()
	gen := func(c elliptic.Curve) *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(c, rand.Reader); return k }
	mk := func(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	ca := func(n int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().AddDate(5, 0, 0),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	rk, ik, lk := gen(elliptic.P384()), gen(issuerCurve), gen(elliptic.P256())
	root := mk(ca(1, "Test Root"), ca(1, "Test Root"), &rk.PublicKey, rk)
	inter := mk(ca(2, "Test Issuing"), root, &ik.PublicKey, rk)
	leaf := mk(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().AddDate(0, -1, 0), NotAfter: time.Now().AddDate(0, 6, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		inter, &lk.PublicKey, ik)
	return pki{
		store: chain.NewStore("Test Root Store", 1, []*x509.Certificate{root}, nil),
		cert:  tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: lk},
	}
}

func serve(t testing.TB, cfg *tls.Config) uint16 {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()).Port()
}

type loopback struct{}

func (loopback) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// checker allows loopback, which production never does (see guard.Check).
func checker(store *chain.Store, port uint16) *Checker {
	allowAll := func(netip.Addr) error { return nil }
	return &Checker{
		Resolver: loopback{}, AddrCheck: allowAll, Port: port, Store: store,
		Dialer: guard.Policy{Port: port, Check: allowAll}.Dialer(2 * time.Second),
		Offers: probe.DefaultOffers, PerFamily: 2, Parallel: 6,
		DNSTimeout: time.Second, HandshakeTimeout: 2 * time.Second, Now: time.Now, Deadline: deadline,
	}
}

func TestCheckEndToEnd(t *testing.T) {
	for _, c := range []struct {
		name    string
		curve   elliptic.Curve
		srv     *tls.Config
		verdict string
		pq      string
	}{
		{"P-256 issuing CA, hybrid server", elliptic.P256(), &tls.Config{}, "fail", "yes"},
		{"P-384 issuing CA, classical-only server", elliptic.P384(), &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP384}}, "pass", "no"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPKI(t, "shop.example.com", c.curve)
			c.srv.Certificates = []tls.Certificate{p.cert}
			rep := checker(p.store, serve(t, c.srv)).Check(context.Background(), "shop.example.com")
			if rep.DurationMS <= 0 {
				t.Fatal("duration not recorded")
			}
			if rep.Verdict != c.verdict || rep.PQ != c.pq || !rep.Consistent || len(rep.Results) != 3 {
				t.Fatalf("verdict %q pq %q consistent %v results %d problem %q", rep.Verdict, rep.PQ, rep.Consistent, len(rep.Results), rep.Problem)
			}
		})
	}
}

func TestCheckProductionGuardRefusesLoopback(t *testing.T) {
	p := newPKI(t, "shop.example.com", elliptic.P384())
	c := checker(p.store, serve(t, &tls.Config{Certificates: []tls.Certificate{p.cert}}))
	c.AddrCheck = guard.Check
	rep := c.Check(context.Background(), "shop.example.com")
	if rep.Problem == "" || len(rep.Results) != 0 || len(rep.Refused) != 1 {
		t.Fatalf("loopback was probed: %+v", rep)
	}
}

type dual struct{}

func (dual) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2606:4700::1")}, nil
}

func TestIPv6NotProbedInStage0(t *testing.T) {
	p := newPKI(t, "shop.example.com", elliptic.P384())
	c := checker(p.store, serve(t, &tls.Config{Certificates: []tls.Certificate{p.cert}}))
	c.Resolver = dual{}
	rep := c.Check(context.Background(), "shop.example.com")
	if len(rep.NotProbed) != 1 || len(rep.Results) != 3 || rep.Verdict != "pass" {
		t.Fatalf("not probed %v, results %d, verdict %q", rep.NotProbed, len(rep.Results), rep.Verdict)
	}
}

// From Stage 1, with the egress-only gateway in place, IPv6 addresses are
// probed too: three offers to each address of each family. (The dialer in
// these tests sends every address to the local server.)
func TestIPv6ProbedInStage1(t *testing.T) {
	p := newPKI(t, "shop.example.com", elliptic.P384())
	c := checker(p.store, serve(t, &tls.Config{Certificates: []tls.Certificate{p.cert}}))
	c.Resolver, c.IPv6 = dual{}, true
	rep := c.Check(context.Background(), "shop.example.com")
	if len(rep.NotProbed) != 0 || len(rep.Addresses) != 2 || len(rep.Results) != 6 || rep.Verdict != "pass" {
		t.Fatalf("addresses %v, not probed %v, results %d, verdict %q", rep.Addresses, rep.NotProbed, len(rep.Results), rep.Verdict)
	}
}

func TestPerTargetLimit(t *testing.T) {
	// Many names can point at one address (a CDN, a shared host). The
	// per-address limit caps handshakes to it whatever name is asked for.
	p := newPKI(t, "shop.example.com", elliptic.P384())
	c := checker(p.store, serve(t, &tls.Config{Certificates: []tls.Certificate{p.cert}}))
	c.PerTarget = limit.New(60, 3, 1000)
	if rep := c.Check(context.Background(), "shop.example.com"); rep.Verdict != "pass" {
		t.Fatalf("first check: %+v", rep.Problem)
	}
	rep := c.Check(context.Background(), "shop.example.com")
	for _, r := range rep.Results {
		if r.ErrKind != "rate-limited" {
			t.Fatalf("second check was not limited: %+v", r)
		}
	}
	if rep.Problem == "" {
		t.Fatal("expected a problem when every handshake is limited")
	}
}

// TestCostPerCheck measures CPU time per check. The TLS server runs in the
// same process, so the figure is an upper bound on the prober's share.
func TestCostPerCheck(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	p := newPKI(t, "shop.example.com", elliptic.P384())
	c := checker(p.store, serve(t, &tls.Config{Certificates: []tls.Certificate{p.cert}}))
	const n = 200
	var before, after syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &before)
	start := time.Now()
	for i := 0; i < n; i++ {
		if rep := c.Check(context.Background(), "shop.example.com"); rep.Verdict != "pass" {
			t.Fatal(rep.Problem)
		}
	}
	wall := time.Since(start)
	syscall.Getrusage(syscall.RUSAGE_SELF, &after)
	cpu := time.Duration(after.Utime.Nano()+after.Stime.Nano()-before.Utime.Nano()-before.Stime.Nano()) / n
	t.Logf("per check (3 handshakes + analysis, server in-process): CPU %.2f ms, wall %.2f ms", float64(cpu.Microseconds())/1000, float64((wall/n).Microseconds())/1000)
}

var _ = net.Dialer{}

type failing struct{ err error }

func (f failing) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, f.err
}

// A lookup failure is reported without the resolver's address, which is
// inside our VPC and has no business on a public page.
func TestDNSProblemHidesResolver(t *testing.T) {
	p := newPKI(t, "shop.example.com", elliptic.P384())
	for _, c := range []struct {
		err  error
		want string
	}{
		{&net.DNSError{Err: "no such host", Name: "x.example", Server: "10.20.0.2:53", IsNotFound: true}, "no such host"},
		{&net.DNSError{Err: "i/o timeout", Name: "x.example", Server: "10.20.0.2:53", IsTimeout: true}, "the lookup timed out"},
		{&net.DNSError{Err: "server misbehaving", Name: "x.example", Server: "10.20.0.2:53", IsTemporary: true}, "temporarily"},
		{errors.New("lookup x.example on 10.20.0.2:53: something else"), "the lookup failed"},
	} {
		ch := checker(p.store, 443)
		ch.Resolver = failing{c.err}
		rep := ch.Check(context.Background(), "x.example")
		if !strings.Contains(rep.Problem, c.want) || strings.Contains(rep.Problem, "10.20.0.2") {
			t.Errorf("%v: problem %q", c.err, rep.Problem)
		}
		if !rep.Deadline.Equal(deadline) {
			t.Errorf("report deadline %v", rep.Deadline)
		}
	}
}
