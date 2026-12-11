// Package probe makes one TLS handshake per offer set and records what the
// server chose, the certificates it served and what the exchange cost.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
)

// Key-exchange group code points (IANA TLS Supported Groups registry).
const (
	GroupP256               = 0x0017
	GroupP384               = 0x0018
	GroupP521               = 0x0019
	GroupX25519             = 0x001D
	GroupX448               = 0x001E
	GroupMLKEM512           = 0x0200
	GroupMLKEM768           = 0x0201
	GroupMLKEM1024          = 0x0202
	GroupSecP256r1MLKEM768  = 0x11EB
	GroupX25519MLKEM768     = 0x11EC
	GroupSecP384r1MLKEM1024 = 0x11ED
)

var groupNames = map[uint16]string{
	GroupP256: "P-256", GroupP384: "P-384", GroupP521: "P-521",
	GroupX25519: "X25519", GroupX448: "X448",
	GroupMLKEM512: "MLKEM512", GroupMLKEM768: "MLKEM768", GroupMLKEM1024: "MLKEM1024",
	GroupSecP256r1MLKEM768: "SecP256r1MLKEM768", GroupX25519MLKEM768: "X25519MLKEM768",
	GroupSecP384r1MLKEM1024: "SecP384r1MLKEM1024",
}

// GroupName returns the registry name of a group, or its hex code point.
func GroupName(g uint16) string {
	if g == 0 {
		return ""
	}
	if n, ok := groupNames[g]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", g)
}

// PostQuantum reports whether a group includes ML-KEM, alone or in a hybrid.
func PostQuantum(g uint16) bool {
	switch g {
	case GroupMLKEM512, GroupMLKEM768, GroupMLKEM1024,
		GroupSecP256r1MLKEM768, GroupX25519MLKEM768, GroupSecP384r1MLKEM1024:
		return true
	}
	return false
}

// Offer is one set of key-exchange groups the probe is willing to use.
// crypto/tls ignores the order of CurvePreferences and applies its own
// preference order, so an offer is defined by membership only. Groups the
// toolchain does not implement are dropped silently by crypto/tls.
type Offer struct {
	Name   string
	Groups []tls.CurveID
}

var (
	// Browser mirrors the groups Chrome offers: hybrid first, then classical.
	Browser = Offer{"browser", []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}}
	// Classical shows what a client without ML-KEM gets.
	Classical = Offer{"classical", []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}}
	// CNSA shows whether the server can use P-384, and the P-384 hybrid
	// when the toolchain implements it (Go 1.26 and later).
	CNSA = Offer{"cnsa", []tls.CurveID{tls.CurveID(GroupSecP384r1MLKEM1024), tls.CurveP384}}

	DefaultOffers = []Offer{Browser, Classical, CNSA}
)

// Dialer is satisfied by *net.Dialer and by the address guard's dialer.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Result is one handshake.
type Result struct {
	Offer      string              `json:"offer"`
	Addr       netip.AddrPort      `json:"addr"`
	ErrKind    string              `json:"err_kind,omitempty"`
	Err        string              `json:"err,omitempty"`
	Version    uint16              `json:"version,omitempty"`
	Group      uint16              `json:"group,omitempty"`
	GroupName  string              `json:"group_name,omitempty"`
	PQ         bool                `json:"post_quantum"`
	HRR        bool                `json:"hello_retry_request"`
	HRRGroup   string              `json:"hrr_group,omitempty"`
	Hellos     int                 `json:"client_hellos"`
	HelloBytes int                 `json:"client_hello_bytes"`
	BytesOut   int                 `json:"bytes_out"`
	BytesIn    int                 `json:"bytes_in"`
	ConnectMS  float64             `json:"connect_ms"`
	TLSMS      float64             `json:"handshake_ms"`
	ALPN       string              `json:"alpn,omitempty"`
	WireNote   string              `json:"wire_note,omitempty"`
	Chain      []*x509.Certificate `json:"-"`
}

type meteredConn struct {
	net.Conn
	in, out int
	server  serverSniffer
	client  clientCounter
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.in += n
	c.server.feed(p[:n])
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	c.client.feed(p)
	n, err := c.Conn.Write(p)
	c.out += n
	return n, err
}

// Probe makes one handshake to addr with SNI host. It never sends
// application data. Certificates are not verified here: the chain package
// does that against the Chrome Root Store. The handshake signature is still
// checked by crypto/tls against the served leaf key.
func Probe(ctx context.Context, d Dialer, host string, addr netip.AddrPort, o Offer) Result {
	r := Result{Offer: o.Name, Addr: addr}
	t0 := time.Now()
	raw, err := d.DialContext(ctx, "tcp", addr.String())
	r.ConnectMS = ms(time.Since(t0))
	if err != nil {
		r.ErrKind, r.Err = classify(err), err.Error()
		return r
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	mc := &meteredConn{Conn: raw}
	tc := tls.Client(mc, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // verified separately against the Chrome Root Store
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   o.Groups,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	t1 := time.Now()
	err = tc.HandshakeContext(ctx)
	r.TLSMS = ms(time.Since(t1))

	f := mc.server.f
	r.Version, r.Group, r.HRR = f.Version, f.Group, f.HRR
	r.GroupName, r.PQ = GroupName(f.Group), PostQuantum(f.Group)
	r.HRRGroup = GroupName(f.HRRGroup)
	r.Hellos = mc.client.ClientHellos
	if len(mc.client.HelloBytes) > 0 {
		r.HelloBytes = mc.client.HelloBytes[0]
	}
	r.WireNote = f.Problem
	if err != nil {
		r.ErrKind, r.Err = classify(err), err.Error()
		if f.HasAlert {
			r.Err = fmt.Sprintf("%s (server alert %d)", r.Err, f.Alert[1])
		}
	} else {
		st := tc.ConnectionState()
		r.ALPN = st.NegotiatedProtocol
		r.Chain = st.PeerCertificates
		if r.Version == 0 {
			r.Version = st.Version
		}
		crossCheck(&r, st, f.Complete)
		_ = tc.Close()
	}
	r.BytesOut, r.BytesIn = mc.out, mc.in
	_ = raw.Close()
	return r
}

// crossCheck compares what the wire parser saw with what crypto/tls reports
// (ConnectionState.CurveID from Go 1.25, HelloRetryRequest from Go 1.26).
// The two are independent readings of the same handshake; a disagreement is
// recorded on the result rather than hidden.
func crossCheck(r *Result, st tls.ConnectionState, onWire bool) {
	lib := uint16(st.CurveID)
	switch {
	case lib != 0 && r.Group == 0:
		r.Group, r.GroupName, r.PQ = lib, GroupName(lib), PostQuantum(lib)
		if r.WireNote == "" {
			r.WireNote = "group not seen on the wire; taken from crypto/tls"
		}
	case lib != 0 && lib != r.Group:
		r.WireNote = fmt.Sprintf("wire parser saw %s but crypto/tls reports %s", GroupName(r.Group), GroupName(lib))
	case !onWire && r.WireNote == "":
		r.WireNote = "group not seen on the wire"
	}
	if st.HelloRetryRequest != r.HRR && r.WireNote == "" {
		r.WireNote = fmt.Sprintf("wire parser saw retry=%v but crypto/tls reports %v", r.HRR, st.HelloRetryRequest)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// classify maps an error to a short, stable kind for the result page and metrics.
func classify(err error) string {
	var ne net.Error
	var ae tls.AlertError
	var re *tls.RecordHeaderError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.As(err, &ae), strings.HasPrefix(err.Error(), "remote error: tls:"):
		return "tls-alert"
	case errors.As(err, &re), strings.Contains(err.Error(), "does not look like a TLS"):
		return "not-tls"
	case strings.Contains(err.Error(), "blocked"):
		return "blocked"
	case strings.HasPrefix(err.Error(), "tls:"):
		return "tls"
	}
	return "other"
}
