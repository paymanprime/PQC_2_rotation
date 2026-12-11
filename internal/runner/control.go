package runner

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Store is where the control plane keeps enrolment tokens, runners, the
// jobs waiting for them and their results. internal/store implements it on
// PostgreSQL; MemStore keeps it in memory for tests.
type Store interface {
	// Redeem spends a one-time enrolment token, given as its SHA-256, and
	// returns its tenant; ErrToken if it is unknown, used or expired.
	Redeem(ctx context.Context, tokenHash []byte) (tenant string, err error)
	// Enrolled records a runner's current certificate: a new runner, or a
	// renewal that replaces the serial (the old certificate stops working).
	Enrolled(ctx context.Context, tenant, runner, serial string, notAfter time.Time) error
	// Current reports whether the runner exists, is not revoked and
	// presents its current certificate.
	Current(ctx context.Context, tenant, runner, serial string) (bool, error)
	// Hello records what a runner says it may do and which version it is.
	Hello(ctx context.Context, tenant, runner string, h Hello) error
	// Next claims the next job for the tenant that this runner may take,
	// or returns nil.
	Next(ctx context.Context, tenant, runner string) (*Job, error)
	// Complete stores a job's result; false if the job is not this
	// tenant's, not open, or meant for another runner.
	Complete(ctx context.Context, tenant, runner string, res Result) (bool, error)
}

// ErrToken is an enrolment token that cannot be redeemed.
var ErrToken = errors.New("enrolment token unknown, used or expired")

// Hello is what a runner reports about itself when it starts.
type Hello struct {
	Version string `json:"version"`
	Allow   Allow  `json:"allow"`
}

// Control is the control plane's runner endpoint. It terminates TLS itself
// (a network load balancer passes TCP through), so it can require client
// certificates from its own CA and use ML-DSA certificates, which an
// application load balancer cannot present.
type Control struct {
	CA       *x509.Certificate
	CAKey    crypto.Signer
	Store    Store
	Lifetime time.Duration    // runner certificates; 30 days
	Poll     time.Duration    // how often a long poll asks the store; 2 s
	MaxWait  time.Duration    // longest long poll; 30 s
	Now      func() time.Time // time.Now unless a test replaces it
	Log      *slog.Logger
	// Mem is the in-memory store when NewControl made one, for tests.
	Mem *MemStore
}

// NewControl makes an endpoint with an in-memory store.
func NewControl(ca *x509.Certificate, key crypto.Signer) *Control {
	m := NewMemStore()
	return &Control{CA: ca, CAKey: key, Store: m, Mem: m, Lifetime: 30 * 24 * time.Hour, Poll: 200 * time.Millisecond}
}

func (c *Control) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// NewToken makes a one-time enrolment token in the in-memory store.
func (c *Control) NewToken(tenant string) string { return c.Mem.NewToken(tenant, c.now()) }

// Enqueue queues a job in the in-memory store.
func (c *Control) Enqueue(tenant string, j Job) { c.Mem.Enqueue(tenant, j) }

// ServerTLS is the endpoint's TLS configuration: TLS 1.3 only, the hybrid
// group first, a client certificate from the runner CA wherever one is
// needed (enrolment has none yet, so it is checked per request).
func (c *Control) ServerTLS(cert tls.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(c.CA)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientCAs: pool,
		ClientAuth: tls.VerifyClientCertIfGiven, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}

// NewCA self-signs the runner CA certificate with its key (in production a
// KMS key). The certificate is published with each release and in the
// runner chart's values; it is made once and kept.
func NewCA(key crypto.Signer, name string, now time.Time) (*x509.Certificate, error) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// ServerCertificate issues the endpoint's own certificate from the CA for
// key, valid for lifetime, naming the host names (or addresses) given.
func (c *Control) ServerCertificate(key crypto.Signer, names []string, lifetime time.Duration) (tls.Certificate, error) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]},
		NotBefore: c.now().Add(-time.Minute), NotAfter: c.now().Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.CA, key.Public(), c.CAKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

func (c *Control) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /runner/v1/enrol", c.enrol)
	mux.HandleFunc("POST /runner/v1/renew", c.renew)
	mux.HandleFunc("POST /runner/v1/hello", c.hello)
	mux.HandleFunc("GET /runner/v1/jobs", c.poll)
	mux.HandleFunc("POST /runner/v1/results/{id}", c.result)
	mux.HandleFunc("GET /runner/v1/ca.pem", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: c.CA.Raw})
	})
	return mux
}

func (c *Control) logWarn(msg string, args ...any) {
	if c.Log != nil {
		c.Log.Warn(msg, args...)
	}
}

func (c *Control) enrol(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" || len(tok) > 200 {
		http.Error(w, ErrToken.Error(), http.StatusUnauthorized)
		return
	}
	h := sha256.Sum256([]byte(tok))
	tenant, err := c.Store.Redeem(r.Context(), h[:])
	switch {
	case errors.Is(err, ErrToken):
		http.Error(w, ErrToken.Error(), http.StatusUnauthorized)
		return
	case err != nil:
		c.logWarn("redeem", "err", err)
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	c.issue(w, r, tenant, "")
}

// renew issues a fresh certificate to a runner that proves it holds its
// current one: same tenant, same runner name, new key. The old certificate
// stops working.
func (c *Control) renew(w http.ResponseWriter, r *http.Request) {
	tenant, id, ok := c.authenticate(w, r)
	if !ok {
		return
	}
	c.issue(w, r, tenant, id)
}

func (c *Control) issue(w http.ResponseWriter, r *http.Request, tenant, id string) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	blk, _ := pem.Decode(body)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		http.Error(w, "expected a PEM certificate request", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, "bad certificate request", http.StatusBadRequest)
		return
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if id == "" {
		id = "runner-" + serial.Text(36)[:10]
	}
	notAfter := c.now().Add(c.Lifetime)
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id, OrganizationalUnit: []string{tenant}},
		NotBefore: c.now().Add(-time.Minute), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.CA, csr.PublicKey, c.CAKey)
	if err != nil {
		c.logWarn("issue", "err", err)
		http.Error(w, "issuing failed", http.StatusInternalServerError)
		return
	}
	// Recorded before the certificate is returned: a certificate the store
	// does not know is never accepted.
	if err := c.Store.Enrolled(r.Context(), tenant, id, serial.String(), notAfter); err != nil {
		c.logWarn("enrolled", "err", err)
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// authenticate returns the tenant and runner named in a verified runner
// certificate that the store says is current, or answers 401.
func (c *Control) authenticate(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "runner certificate required", http.StatusUnauthorized)
		return "", "", false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if len(leaf.Subject.OrganizationalUnit) != 1 || leaf.Subject.CommonName == "" {
		http.Error(w, "runner certificate required", http.StatusUnauthorized)
		return "", "", false
	}
	tenant, id := leaf.Subject.OrganizationalUnit[0], leaf.Subject.CommonName
	ok, err := c.Store.Current(r.Context(), tenant, id, leaf.SerialNumber.String())
	if err != nil {
		c.logWarn("current", "err", err)
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return "", "", false
	}
	if !ok {
		http.Error(w, "runner certificate revoked or replaced", http.StatusUnauthorized)
		return "", "", false
	}
	return tenant, id, true
}

func (c *Control) hello(w http.ResponseWriter, r *http.Request) {
	tenant, id, ok := c.authenticate(w, r)
	if !ok {
		return
	}
	var h Hello
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&h); err != nil || len(h.Version) > 64 {
		http.Error(w, "bad hello", http.StatusBadRequest)
		return
	}
	if err := c.Store.Hello(r.Context(), tenant, id, h); err != nil {
		c.logWarn("hello", "err", err)
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c *Control) poll(w http.ResponseWriter, r *http.Request) {
	tenant, id, ok := c.authenticate(w, r)
	if !ok {
		return
	}
	maxWait := c.MaxWait
	if maxWait == 0 {
		maxWait = 30 * time.Second
	}
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	deadline := time.Now().Add(min(time.Duration(max(wait, 0))*time.Second, maxWait))
	every := c.Poll
	if every == 0 {
		every = 2 * time.Second
	}
	for {
		j, err := c.Store.Next(r.Context(), tenant, id)
		if err != nil {
			c.logWarn("next", "err", err)
			http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
			return
		}
		if j != nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(j)
			return
		}
		if time.Now().After(deadline) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-time.After(every):
		case <-r.Context().Done():
			return
		}
	}
}

func (c *Control) result(w http.ResponseWriter, r *http.Request) {
	tenant, id, ok := c.authenticate(w, r)
	if !ok {
		return
	}
	var res Result
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&res); err != nil || res.JobID != r.PathValue("id") {
		http.Error(w, "bad result", http.StatusBadRequest)
		return
	}
	done, err := c.Store.Complete(r.Context(), tenant, id, res)
	if err != nil {
		c.logWarn("complete", "err", err)
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	if !done {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
