package lab

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestGo127MLDSA settles the Go peer that Stage 4 left recorded but not
// asserted. Go 1.27 parses and verifies ML-DSA certificates, and signs and
// verifies ML-DSA in TLS 1.3 handshakes, but it leaves ML-DSA out of the
// signature_algorithms_cert extension it sends (go.dev/issue/82536, a
// workaround for middleboxes). A server that honours that extension, as
// OpenSSL does, then has no chain to send and fails the handshake. A Go
// server does not consult it when choosing a chain, so Go to Go works.
//
// For the PKI playbook this means a Go 1.27 relying party is "no" for a
// server on OpenSSL with an ML-DSA chain, and "yes" for a Go server, so
// pki.Choose keeps treating Go workloads as blockers unless every server
// they call is measured.
func TestGo127MLDSA(t *testing.T) {
	if !goHasMLDSA() {
		t.Skip("needs Go 1.27 or later")
	}
	if err := PQAvailable(); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	hs, err := MakePKI(dir)
	if err != nil {
		t.Fatal(err)
	}
	both := filepath.Join(dir, "both.pem")
	Bundle(both, filepath.Join(hs["ec"].Dir, "root.pem"), filepath.Join(hs["pq"].Dir, "root.pem"))
	pemBytes, _ := os.ReadFile(both)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("bundle not parsed")
	}

	// 1. What Go advertises: capture the ClientHello at a Go server.
	var hello *tls.ClientHelloInfo
	pq := hs["pq"]
	cert, err := tls.LoadX509KeyPair(filepath.Join(pq.Dir, "chain.pem"), filepath.Join(pq.Dir, "key.pem"))
	if err != nil {
		t.Fatalf("Go cannot load the ML-DSA chain and key: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = h
			return nil, nil
		},
	})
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
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if tc, ok := c.(*tls.Conn); ok && tc.Handshake() == nil {
					tc.Write([]byte("ok\n"))
				}
			}(c)
		}
	}()
	goAddr := ln.Addr().String()

	goPeer := GoPeer{Label: goLabel(), Roots: pool}
	r := goPeer.Connect(context.Background(), goAddr, "svc.lab.test")
	t.Logf("%s client -> %s server, ML-DSA-65 chain: ok=%v %s", goLabel(), goLabel(), r.OK, r.Error)
	if !r.OK {
		t.Errorf("Go to Go with an ML-DSA chain: %s", r.Error)
	}
	if hello == nil {
		t.Fatal("no ClientHello seen")
	}
	var sigAlgs []string
	hasMLDSA := false
	for _, s := range hello.SignatureSchemes {
		sigAlgs = append(sigAlgs, s.String())
		if s == tls.MLDSA44 || s == tls.MLDSA65 || s == tls.MLDSA87 {
			hasMLDSA = true
		}
	}
	t.Logf("%s signature_algorithms: %s", goLabel(), strings.Join(sigAlgs, " "))
	if !hasMLDSA {
		t.Errorf("Go no longer offers ML-DSA in signature_algorithms")
	}

	// signature_algorithms_cert is not in ClientHelloInfo: read it from the
	// raw ClientHello.
	certAlgs, err := rawSigAlgsCert(goPeer)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s signature_algorithms_cert: %s", goLabel(), strings.Join(certAlgs, " "))
	certHasMLDSA := false
	for _, a := range certAlgs {
		certHasMLDSA = certHasMLDSA || strings.HasPrefix(a, "MLDSA")
	}

	// 2. Go against an OpenSSL 4.0 server with the same chain.
	addr, stop, err := PQServer(filepath.Join(pq.Dir, "chain.pem"), filepath.Join(pq.Dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	r = goPeer.Connect(context.Background(), addr, "svc.lab.test")
	log := stop()
	t.Logf("%s client -> OpenSSL 4.0 server, ML-DSA-65 chain: ok=%v %s", goLabel(), r.OK, r.Error)
	switch {
	case certHasMLDSA:
		// A later Go sends ML-DSA again: record it; pki.runtimeSupport needs revisiting.
		t.Logf("Go sends ML-DSA in signature_algorithms_cert: the workaround of go.dev/issue/82536 is gone; revisit pki.runtimeSupport (OpenSSL server ok=%v)", r.OK)
	case r.OK:
		t.Errorf("OpenSSL sent an ML-DSA chain the client did not list")
	case !strings.Contains(r.Error, "handshake failure"):
		t.Errorf("unexpected failure: %s (server: %.200s)", r.Error, log)
	}

	// 3. Other clients against the Go server: Go serves ML-DSA chains to them.
	for _, p := range pqPeers(t, both, false)[1:] {
		r := p.Connect(context.Background(), goAddr, "svc.lab.test")
		d := r.Error
		if len(d) > 100 {
			d = d[:100]
		}
		t.Logf("%-24s -> %s server: ok=%v %s", p.Name(), goLabel(), r.OK, d)
		switch p.Name() {
		case "Node 22 (OpenSSL 3.5)", "OpenSSL 4.0 (pyOpenSSL)":
			if !r.OK {
				t.Errorf("%s against a Go server with an ML-DSA chain: %s", p.Name(), r.Error)
			}
		case "OpenSSL 3.0 (system)", "Java 21":
			if r.OK {
				t.Errorf("%s accepted an ML-DSA chain", p.Name())
			}
		}
	}
}

// rawSigAlgsCert dials a listener that reads the ClientHello and returns the
// schemes in its signature_algorithms_cert extension (type 50).
func rawSigAlgsCert(p GoPeer) ([]string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 0, 4096)
		tmp := make([]byte, 4096)
		for {
			n, err := c.Read(tmp)
			buf = append(buf, tmp[:n]...)
			if len(buf) >= 5 && len(buf) >= 5+int(buf[3])<<8|int(buf[4]) || err != nil {
				break
			}
		}
		got <- buf
	}()
	go p.Connect(context.Background(), ln.Addr().String(), "svc.lab.test")
	rec := <-got
	if len(rec) < 5 || rec[0] != 22 {
		return nil, errRaw("no handshake record")
	}
	b := rec[5:]
	if len(b) < 4 || b[0] != 1 {
		return nil, errRaw("not a ClientHello")
	}
	b = b[4:]
	skip := func(n int) bool {
		if len(b) < n {
			return false
		}
		b = b[n:]
		return true
	}
	u8 := func() int {
		if len(b) < 1 {
			return -1
		}
		v := int(b[0])
		b = b[1:]
		return v
	}
	u16 := func() int {
		if len(b) < 2 {
			return -1
		}
		v := int(b[0])<<8 | int(b[1])
		b = b[2:]
		return v
	}
	if !skip(2+32) || !skip(u8()) || !skip(u16()) || !skip(u8()) || u16() < 0 {
		return nil, errRaw("short ClientHello")
	}
	for len(b) >= 4 {
		typ, n := u16(), u16()
		if len(b) < n {
			break
		}
		body := b[:n]
		b = b[n:]
		if typ != 50 || len(body) < 2 {
			continue
		}
		var out []string
		for i := 2; i+1 < len(body); i += 2 {
			out = append(out, tls.SignatureScheme(uint16(body[i])<<8|uint16(body[i+1])).String())
		}
		return out, nil
	}
	return []string{"(extension absent)"}, nil
}

type errRaw string

func (e errRaw) Error() string { return string(e) }
