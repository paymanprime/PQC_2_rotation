package runner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/lab"
	"github.com/paymanprime/rotation_pqc/internal/probe"
)

// ca makes a runner CA and the endpoint's certificate the way production
// does: ML-DSA-65 keys, the certificate issued by Control.ServerCertificate.
func ca(t *testing.T) (*x509.Certificate, crypto.Signer, tls.Certificate) {
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	c, err := NewCA(key, "Autopilot runner CA (test)", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	skey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	srv, err := (&Control{CA: c, CAKey: key}).ServerCertificate(skey, []string{"runner.test", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return c, key, srv
}

// caP384 is the classical CA the endpoint also accepts (a KMS ECC_NIST_P384
// key), for an account where ML-DSA keys are not available.
func caP384(t *testing.T) (*x509.Certificate, crypto.Signer, tls.Certificate) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c, err := NewCA(key, "Autopilot runner CA (P-384 test)", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	skey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	srv, err := (&Control{CA: c, CAKey: key}).ServerCertificate(skey, []string{"runner.test", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return c, key, srv
}

// tlsServer counts the connections it accepts.
func tlsServer(t *testing.T, cert tls.Certificate) (string, *atomic.Int32) {
	var n atomic.Int32
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return ln.Addr().String(), &n
}

func TestRunner(t *testing.T) {
	caCert, caKey, srvCert := ca(t)
	ctl := NewControl(caCert, caKey)
	srv := httptest.NewUnstartedServer(ctl.Handler())
	srv.TLS = ctl.ServerTLS(srvCert)
	srv.StartTLS()
	defer srv.Close()
	// A passive intermediary in front of the endpoint reads the negotiated group.
	tap, _ := lab.NewTLSTamper(srv.Listener.Addr().String(), 0)
	defer tap.Close()
	control := "https://" + tap.Addr()
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	tok := ctl.NewToken("t-acme")
	cfg, err := Enrol(context.Background(), control, tok, roots)
	if err != nil {
		t.Fatal(err)
	}
	if g := tap.LastServerFlight().Group; g != probe.GroupX25519MLKEM768 {
		t.Fatalf("channel group %s", probe.GroupName(g))
	}
	// Both ends authenticate with ML-DSA-65: the runner's certificate, the
	// endpoint's and the CA's.
	if l := cfg.Certificates[0].Leaf; l.PublicKeyAlgorithm != x509.MLDSA || l.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("runner certificate: %v key, %v signature", l.PublicKeyAlgorithm, l.SignatureAlgorithm)
	}
	if srvCert.Leaf.PublicKeyAlgorithm != x509.MLDSA || caCert.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatal("endpoint or CA certificate is not ML-DSA")
	}
	if _, err := Enrol(context.Background(), control, tok, roots); err == nil {
		t.Fatal("enrolment token reused")
	}
	// Without a runner certificate nothing can be polled.
	anon := &http.Client{Transport: &http.Transport{TLSClientConfig: ChannelTLS(roots)}}
	if r, err := anon.Get(control + "/runner/v1/jobs"); err != nil || r.StatusCode != 401 {
		t.Fatalf("anonymous poll: %v %v", r, err)
	}

	allowed, okCount := tlsServer(t, srvCert)
	other, otherCount := tlsServer(t, srvCert)
	_, aport, _ := net.SplitHostPort(allowed)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	os.WriteFile(logPath, []byte("2027-04-01T10:00:00+00:00 10.0.0.1 TLSv1.3 X25519MLKEM768 \"Mozilla/5.0 Chrome/140\" 200\n"+
		"2027-04-01T10:00:01+00:00 10.0.0.2 TLSv1.3 X25519 \"okhttp/4.12\" 200\n"), 0o600)
	r := &Runner{Control: control, TLS: cfg, Dialer: &net.Dialer{}, Wait: 1,
		Allow:   Allow{Probe: []string{"127.0.0.1/32:" + aport, "0.0.0.0/0:80"}, Logs: []string{logPath}},
		Resolve: func(string) ([]netip.Addr, error) { return nil, os.ErrNotExist }}
	jobs := []Job{
		{ID: "j1", Kind: "probe", Target: allowed, ServerSNI: "runner.test"},
		{ID: "j2", Kind: "probe", Target: other},
		{ID: "j3", Kind: "probe", Target: "169.254.169.254:80"},
		{ID: "j4", Kind: "nginx-access", Path: logPath, Format: `$time_iso8601 $remote_addr $ssl_protocol $ssl_curve "$http_user_agent" $status`},
		{ID: "j5", Kind: "nginx-access", Path: "/etc/shadow", Format: "$ssl_curve"},
		{ID: "j6", Kind: "nginx-access", Path: dir + "/../" + filepath.Base(dir) + "/access.log", Format: "$ssl_curve"},
	}
	for _, j := range jobs {
		ctl.Enqueue("t-acme", j)
	}
	ctl.Enqueue("t-globex", Job{ID: "g1", Kind: "probe", Target: allowed})
	for i := 0; i < 10; i++ {
		if ran, err := r.Once(context.Background()); err != nil || !ran {
			break
		}
	}
	res := ctl.Mem.Results()
	if len(res) != 6 {
		t.Fatalf("%d results", len(res))
	}
	if res["j1"].Refused != "" || len(res["j1"].Probes) != 2 || okCount.Load() != 2 {
		t.Fatalf("allowed probe: %+v, %d connections", res["j1"], okCount.Load())
	}
	if res["j2"].Refused == "" || res["j3"].Refused == "" || res["j5"].Refused == "" || res["j6"].Refused == "" || otherCount.Load() != 0 {
		t.Fatalf("refusals: %q %q %q %q; other server saw %d connections", res["j2"].Refused, res["j3"].Refused, res["j5"].Refused, res["j6"].Refused, otherCount.Load())
	}
	tl := res["j4"].Tally
	if tl == nil || tl.Groups["browsers"]["X25519MLKEM768"] != 1 || tl.Groups["java"]["X25519"] != 1 {
		t.Fatalf("tally: %+v", tl)
	}
	if _, ok := res["g1"]; ok {
		t.Fatal("ran another tenant's job")
	}
	for _, id := range []string{"j2", "j3", "j5", "j6"} {
		t.Logf("%s refused: %s", id, res[id].Refused)
	}
	t.Logf("channel: TLS 1.3, %s, ML-DSA-65 certificates on both sides; runner certificate issued to tenant t-acme", probe.GroupName(probe.GroupX25519MLKEM768))
}

func TestIdentityRoundTrip(t *testing.T) {
	caCert, caKey, srvCert := ca(t)
	ctl := NewControl(caCert, caKey)
	srv := httptest.NewUnstartedServer(ctl.Handler())
	srv.TLS = ctl.ServerTLS(srvCert)
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	cfg, err := Enrol(context.Background(), srv.URL, ctl.NewToken("t-acme"), roots)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := SaveIdentity(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "runner.key")); st.Mode().Perm() != 0o600 {
		t.Fatal("key mode")
	}
	again, err := LoadIdentity(dir, roots)
	if err != nil {
		t.Fatal(err)
	}
	ctl.Enqueue("t-acme", Job{ID: "x", Kind: "nope"})
	r := &Runner{Control: srv.URL, TLS: again, Wait: 1}
	if ran, err := r.Once(context.Background()); !ran || err != nil || ctl.Mem.Results()["x"].Refused == "" {
		t.Fatalf("restarted runner: %v %v %+v", ran, err, ctl.Mem.Results())
	}
}

func TestRenewAndRevoke(t *testing.T) {
	caCert, caKey, srvCert := ca(t)
	ctl := NewControl(caCert, caKey)
	srv := httptest.NewUnstartedServer(ctl.Handler())
	srv.TLS = ctl.ServerTLS(srvCert)
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	ctx := context.Background()
	cfg, err := Enrol(ctx, srv.URL, ctl.NewToken("t-acme"), roots)
	if err != nil {
		t.Fatal(err)
	}
	old := cfg.Certificates[0].Leaf
	if NeedsRenewal(cfg, old.NotBefore.Add(19*24*time.Hour)) || !NeedsRenewal(cfg, old.NotBefore.Add(21*24*time.Hour)) {
		t.Fatal("renewal window")
	}
	next, err := Renew(ctx, srv.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	nl := next.Certificates[0].Leaf
	if nl.Subject.CommonName != old.Subject.CommonName || nl.Subject.OrganizationalUnit[0] != "t-acme" || nl.SerialNumber.Cmp(old.SerialNumber) == 0 {
		t.Fatalf("renewed certificate: %v", nl.Subject)
	}
	if _, err := Renew(ctx, srv.URL, ChannelTLS(roots)); err == nil {
		t.Fatal("renewed without a certificate")
	}
	// The certificate a renewal replaced no longer works.
	if _, err := (&Runner{Control: srv.URL, TLS: cfg, Wait: 1}).Once(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("replaced certificate polled: %v", err)
	}
	if _, err := (&Runner{Control: srv.URL, TLS: next, Wait: 1}).Once(ctx); err != nil {
		t.Fatalf("renewed certificate: %v", err)
	}
	ctl.Mem.Revoke(nl.Subject.CommonName)
	r := &Runner{Control: srv.URL, TLS: next, Wait: 1}
	if _, err := r.Once(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("revoked runner polled: %v", err)
	}
	if _, err := Renew(ctx, srv.URL, next); err == nil {
		t.Fatal("revoked runner renewed")
	}
	t.Logf("renewed %s to serial ...%x; after revocation: poll 401, renew refused", nl.Subject.CommonName, nl.SerialNumber.Bytes()[12:])
}

// TestP384CA: the endpoint works with a classical P-384 CA too; runners
// still bring ML-DSA-65 keys.
func TestP384CA(t *testing.T) {
	caCert, caKey, srvCert := caP384(t)
	ctl := NewControl(caCert, caKey)
	srv := httptest.NewUnstartedServer(ctl.Handler())
	srv.TLS = ctl.ServerTLS(srvCert)
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	cfg, err := Enrol(context.Background(), srv.URL, ctl.NewToken("t-acme"), roots)
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.Certificates[0].Leaf; l.PublicKeyAlgorithm != x509.MLDSA || l.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("%v key, %v signature", l.PublicKeyAlgorithm, l.SignatureAlgorithm)
	}
}

// TestHello: a runner reports its version and allow-list; the endpoint
// keeps what it said.
func TestHello(t *testing.T) {
	caCert, caKey, srvCert := ca(t)
	ctl := NewControl(caCert, caKey)
	srv := httptest.NewUnstartedServer(ctl.Handler())
	srv.TLS = ctl.ServerTLS(srvCert)
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	cfg, err := Enrol(context.Background(), srv.URL, ctl.NewToken("t-acme"), roots)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Control: srv.URL, TLS: cfg, Allow: Allow{Logs: []string{"/var/log/nginx/*"}}}
	if err := r.SayHello(context.Background(), "1.5.0"); err != nil {
		t.Fatal(err)
	}
	if h := ctl.Mem.HelloOf(cfg.Certificates[0].Leaf.Subject.CommonName); h.Version != "1.5.0" || h.Allow.Logs[0] != "/var/log/nginx/*" {
		t.Fatalf("%+v", h)
	}
}

// TestPinnedJob: a job meant for one runner is not given to another of the
// same tenant.
func TestPinnedJob(t *testing.T) {
	caCert, caKey, srvCert := ca(t)
	ctl := NewControl(caCert, caKey)
	srv := httptest.NewUnstartedServer(ctl.Handler())
	srv.TLS = ctl.ServerTLS(srvCert)
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	a, _ := Enrol(context.Background(), srv.URL, ctl.NewToken("t-acme"), roots)
	b, _ := Enrol(context.Background(), srv.URL, ctl.NewToken("t-acme"), roots)
	ctl.Enqueue("t-acme", Job{ID: "p1", Kind: "nope", Runner: a.Certificates[0].Leaf.Subject.CommonName})
	if ran, _ := (&Runner{Control: srv.URL, TLS: b, Wait: 1}).Once(context.Background()); ran {
		t.Fatal("another runner took a pinned job")
	}
	if ran, _ := (&Runner{Control: srv.URL, TLS: a, Wait: 1}).Once(context.Background()); !ran {
		t.Fatal("the pinned runner did not get its job")
	}
}
