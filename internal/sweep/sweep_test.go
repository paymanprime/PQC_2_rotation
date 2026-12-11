package sweep

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/chain"
	"github.com/paymanprime/rotation_pqc/internal/check"
	"github.com/paymanprime/rotation_pqc/internal/guard"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

type fake map[string]string

func (f fake) Check(_ context.Context, host string) check.Report {
	return check.Report{Host: host, Verdict: f[host], CheckedAt: time.Now()}
}

func TestCompare(t *testing.T) {
	targets := []Target{{"acme", "a.example.com"}, {"acme", "b.example.com"}, {"beta", "c.example.com"}}
	prev := map[string]Row{"acme|a.example.com": {Verdict: "pass"}, "acme|b.example.com": {Verdict: "fail"}, "beta|c.example.com": {Verdict: "pass"}}
	rows, s := Run(context.Background(), fake{"a.example.com": "fail", "b.example.com": "pass", "c.example.com": "pass"}, targets, 2, prev)
	if s.Changed != 2 || len(s.Worsened) != 1 || s.Worsened[0].Host != "a.example.com" || s.ByTenant["acme"]["pass"] != 1 {
		t.Fatalf("%+v", s)
	}
	var buf bytes.Buffer
	WriteCSV(&buf, rows)
	if !strings.Contains(buf.String(), "acme,a.example.com,fail,pass,true") {
		t.Fatalf("csv: %s", buf.String())
	}
}

// loopback resolves every name to 127.0.0.1.
type loopback struct{}

func (loopback) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// TestThroughput runs the real checker against local TLS servers to measure
// what one task sustains, for the "within an hour" requirement.
func TestThroughput(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	rk, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rder, _ := x509.CreateCertificate(rand.Reader, root, root, &rk.PublicKey, rk)
	rc, _ := x509.ParseCertificate(rder)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var names []string
	for i := 0; i < 200; i++ {
		names = append(names, fmt.Sprintf("h%03d.example.com", i))
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "sweep"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 3, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	lder, _ := x509.CreateCertificate(rand.Reader, leaf, rc, &lk.PublicKey, rk)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{lder}, PrivateKey: lk}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	port := netip.MustParseAddrPort(ln.Addr().String()).Port()
	allow := func(netip.Addr) error { return nil }
	c := &check.Checker{Resolver: loopback{}, AddrCheck: allow, Port: port, Store: chain.NewStore("t", 1, []*x509.Certificate{rc}, nil),
		Dialer: guard.Policy{Port: port, Check: allow}.Dialer(2 * time.Second), Offers: probe.DefaultOffers, PerFamily: 2, Parallel: 6,
		DNSTimeout: time.Second, HandshakeTimeout: 2 * time.Second, Now: time.Now, Deadline: time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)}
	var targets []Target
	for _, n := range names {
		targets = append(targets, Target{"t", n})
	}
	_, s := Run(context.Background(), c, targets, 16, nil)
	if s.ByVerdict["pass"] != len(names) {
		t.Fatalf("%+v", s.ByVerdict)
	}
	t.Logf("%d checks in %.2f s: %.0f checks a second on this machine (server in-process)", s.Targets, s.Seconds, float64(s.Targets)/s.Seconds)
}

func TestReadTargetsAndPrevious(t *testing.T) {
	ts, skipped, err := ReadTargets(strings.NewReader("tenant,host\nacme, API.Example.com.\nacme,api.example.com\nbeta,10.0.0.1\nbeta\n"))
	if err != nil || len(ts) != 1 || ts[0].Host != "api.example.com" || len(skipped) != 2 {
		t.Fatalf("%v %v %v", ts, skipped, err)
	}
	prev, err := ReadPrevious([]byte(`[{"tenant":"acme","host":"api.example.com","verdict":"fail"}]`))
	if err != nil || prev["acme|api.example.com"].Verdict != "fail" {
		t.Fatal(prev, err)
	}
	if _, err := ReadPrevious([]byte(`{`)); err == nil {
		t.Fatal("bad JSON accepted")
	}
	// A name that stops answering is worse than any verdict.
	_, s := Run(context.Background(), fake{"api.example.com": ""}, ts, 1, prev)
	if len(s.Worsened) != 1 || s.ByVerdict["no-result"] != 1 {
		t.Fatalf("%+v", s)
	}
}
