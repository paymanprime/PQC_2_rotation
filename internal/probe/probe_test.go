package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"
)

func selfSigned(t testing.TB) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test"},
		DNSNames: []string{"probe.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// serve starts a TLS server with cfg and returns its address.
func serve(t testing.TB, cfg *tls.Config) netip.AddrPort {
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
	return netip.MustParseAddrPort(ln.Addr().String())
}

// serveRaw starts a TCP server that runs fn on each connection.
func serveRaw(t testing.TB, fn func(net.Conn)) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go fn(c)
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func run(t *testing.T, addr netip.AddrPort, o Offer) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return Probe(ctx, &net.Dialer{}, "probe.test", addr, o)
}

func TestHRRConstant(t *testing.T) {
	if sha256.Sum256([]byte("HelloRetryRequest")) != hrrRandom {
		t.Fatal("hrrRandom is not SHA-256(\"HelloRetryRequest\")")
	}
}

func TestNegotiation(t *testing.T) {
	cert := selfSigned(t)
	def := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	p384 := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.CurveP384}})
	tls12 := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	p256only := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.CurveP256}})
	classical := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}})

	cases := []struct {
		name    string
		addr    netip.AddrPort
		offer   Offer
		version uint16
		group   string
		hrr     bool
		hellos  int
		errKind string
	}{
		{"default server, browser offer", def, Browser, 0x0304, "X25519MLKEM768", false, 1, ""},
		{"default server, classical offer", def, Classical, 0x0304, "X25519", false, 1, ""},
		// Since Go 1.26 servers enable SecP384r1MLKEM1024 by default, and the
		// CNSA offer sends its key share alongside a plain P-384 share.
		{"default server, CNSA offer", def, CNSA, 0x0304, "SecP384r1MLKEM1024", false, 1, ""},
		{"classical server, browser offer", classical, Browser, 0x0304, "X25519", false, 1, ""},
		{"P-384-only server, browser offer", p384, Browser, 0x0304, "P-384", true, 2, ""},
		{"P-384-only server, CNSA offer", p384, CNSA, 0x0304, "P-384", false, 1, ""},
		{"TLS 1.2 server, browser offer", tls12, Browser, 0x0303, "X25519", false, 1, ""},
		{"TLS 1.2 server, CNSA offer", tls12, CNSA, 0x0303, "P-384", false, 1, ""},
		{"P-256-only server, CNSA offer", p256only, CNSA, 0, "", false, 1, "tls-alert"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := run(t, c.addr, c.offer)
			if r.ErrKind != c.errKind {
				t.Fatalf("err kind %q (%s), want %q", r.ErrKind, r.Err, c.errKind)
			}
			if r.Version != c.version || r.GroupName != c.group || r.HRR != c.hrr || r.Hellos != c.hellos {
				t.Fatalf("got version %#x group %q hrr %v hellos %d; want %#x %q %v %d",
					r.Version, r.GroupName, r.HRR, r.Hellos, c.version, c.group, c.hrr, c.hellos)
			}
			if c.errKind == "" && len(r.Chain) != 1 {
				t.Fatalf("chain length %d", len(r.Chain))
			}
			// The wire parser and crypto/tls must agree on the group and on
			// whether a retry happened.
			if c.errKind == "" && r.WireNote != "" {
				t.Fatalf("cross-check: %s", r.WireNote)
			}
			t.Logf("hello %d B, out %d B, in %d B, handshake %.2f ms", r.HelloBytes, r.BytesOut, r.BytesIn, r.TLSMS)
		})
	}
}

func TestHelloSizes(t *testing.T) {
	def := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	b, c := run(t, def, Browser), run(t, def, Classical)
	// The browser offer adds one key share: the X25519MLKEM768 share is a
	// 1,184-byte ML-KEM-768 encapsulation key followed by a 32-byte X25519
	// key, plus a 4-byte group and length header; supported_groups lists one
	// more 2-byte group. 1184 + 32 + 4 + 2 = 1222.
	if d := b.HelloBytes - c.HelloBytes; d != 1222 {
		t.Fatalf("browser hello %d B, classical %d B: difference %d, want 1222", b.HelloBytes, c.HelloBytes, d)
	}
}

func TestFailures(t *testing.T) {
	notTLS := serveRaw(t, func(c net.Conn) {
		c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		c.Close()
	})
	silent := serveRaw(t, func(c net.Conn) { time.Sleep(3 * time.Second); c.Close() })
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()

	for _, c := range []struct {
		name string
		addr netip.AddrPort
		kind string
	}{
		{"plain HTTP", notTLS, "not-tls"},
		{"silent server", silent, "timeout"},
		{"closed port", closed, "refused"},
	} {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			r := run(t, c.addr, Browser)
			if r.ErrKind != c.kind {
				t.Fatalf("kind %q (%s), want %q", r.ErrKind, r.Err, c.kind)
			}
			if time.Since(start) > 2500*time.Millisecond {
				t.Fatal("deadline not enforced")
			}
		})
	}
}

func TestSnifferFragmented(t *testing.T) {
	// Feed a captured TLS 1.2 flight one byte at a time: the parser must
	// reassemble records and handshake messages that arrive in pieces.
	cert := selfSigned(t)
	srv := serveRaw(t, func(c net.Conn) {
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
		_ = s.Handshake()
		c.Close()
	})
	var captured []byte
	d := &captureDialer{sink: &captured}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if r := Probe(ctx, d, "probe.test", srv, Browser); r.ErrKind != "" {
		t.Fatal(r.Err)
	}
	var w serverSniffer
	for i := range captured {
		w.feed(captured[i : i+1])
	}
	if !w.f.Complete || GroupName(w.f.Group) != "X25519" || w.f.Version != 0x0303 {
		t.Fatalf("byte-at-a-time parse: %+v", w.f)
	}
}

type captureDialer struct{ sink *[]byte }

func (d *captureDialer) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, n, a)
	if err != nil {
		return nil, err
	}
	return &captureConn{Conn: c, sink: d.sink}, nil
}

type captureConn struct {
	net.Conn
	sink *[]byte
}

func (c *captureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	*c.sink = append(*c.sink, p[:n]...)
	return n, err
}

func TestSnifferNeverPanics(t *testing.T) {
	// Truncated and corrupted inputs must be rejected, not crash the parser.
	seeds := [][]byte{
		{22, 3, 3, 0, 4, 2, 0, 0, 40},
		{22, 3, 3, 0, 6, 2, 0, 0, 2, 3, 3},
		{22, 3, 3, 0xff, 0xff},
		{21, 3, 3, 0, 2, 2, 40},
	}
	for _, s := range seeds {
		var w serverSniffer
		w.feed(s)
	}
	buf := make([]byte, 4096)
	for i := 0; i < 2000; i++ {
		rand.Read(buf)
		buf[0] = 22
		var w serverSniffer
		w.feed(buf[:1+int(buf[1])*16])
	}
}

func BenchmarkHandshake(b *testing.B) {
	srv := serve(b, &tls.Config{Certificates: []tls.Certificate{selfSigned(b)}})
	for _, o := range []Offer{Browser, Classical, CNSA} {
		b.Run(o.Name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				if r := Probe(ctx, &net.Dialer{}, "probe.test", srv, o); r.ErrKind != "" {
					b.Fatal(r.Err)
				}
				cancel()
			}
		})
	}
}
