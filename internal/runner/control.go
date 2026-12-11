package runner

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Control is the control plane's runner endpoint. It terminates TLS itself
// (a network load balancer passes TCP through), so it can require client
// certificates from its own CA and, with Go 1.27, use ML-DSA certificates
// that an application load balancer cannot present.
type Control struct {
	CA       *x509.Certificate
	CAKey    crypto.Signer
	Lifetime time.Duration
	Now      func() time.Time

	mu      sync.Mutex
	tokens  map[string]enrolToken
	queue   map[string][]Job // by tenant
	owner   map[string]string
	Results map[string]Result
	revoked map[string]bool // certificate serials, as decimal strings
	wake    chan struct{}
}

type enrolToken struct {
	tenant  string
	expires time.Time
	used    bool
}

func NewControl(ca *x509.Certificate, key crypto.Signer) *Control {
	return &Control{CA: ca, CAKey: key, Lifetime: 30 * 24 * time.Hour, tokens: map[string]enrolToken{}, queue: map[string][]Job{},
		owner: map[string]string{}, Results: map[string]Result{}, revoked: map[string]bool{}, wake: make(chan struct{}, 1)}
}

func (c *Control) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// NewToken makes a one-time enrolment token for a tenant, valid a day.
func (c *Control) NewToken(tenant string) string {
	b := make([]byte, 24)
	rand.Read(b)
	t := hex.EncodeToString(b)
	c.mu.Lock()
	c.tokens[t] = enrolToken{tenant: tenant, expires: c.now().Add(24 * time.Hour)}
	c.mu.Unlock()
	return t
}

func (c *Control) Enqueue(tenant string, j Job) {
	c.mu.Lock()
	c.queue[tenant] = append(c.queue[tenant], j)
	c.owner[j.ID] = tenant
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// ServerTLS is the endpoint's TLS configuration.
func (c *Control) ServerTLS(cert tls.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(c.CA)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientCAs: pool,
		ClientAuth: tls.VerifyClientCertIfGiven, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}

func (c *Control) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /runner/v1/enrol", c.enrol)
	mux.HandleFunc("POST /runner/v1/renew", c.renew)
	mux.HandleFunc("GET /runner/v1/jobs", c.poll)
	mux.HandleFunc("POST /runner/v1/results/{id}", c.result)
	return mux
}

func (c *Control) enrol(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	c.mu.Lock()
	t, ok := c.tokens[tok]
	if ok && !t.used && c.now().Before(t.expires) {
		t.used = true
		c.tokens[tok] = t
	} else {
		ok = false
	}
	c.mu.Unlock()
	if !ok {
		http.Error(w, "enrolment token unknown, used or expired", http.StatusUnauthorized)
		return
	}
	c.issue(w, r, t.tenant, "")
}

// Revoke stops a runner certificate from polling, posting or renewing.
func (c *Control) Revoke(serial *big.Int) {
	c.mu.Lock()
	c.revoked[serial.String()] = true
	c.mu.Unlock()
}

// renew issues a fresh certificate to a runner that proves it holds a
// current one: same tenant, same runner name, new key.
func (c *Control) renew(w http.ResponseWriter, r *http.Request) {
	tenant, ok := c.tenantOf(r)
	if !ok {
		http.Error(w, "runner certificate required", http.StatusUnauthorized)
		return
	}
	c.issue(w, r, tenant, r.TLS.VerifiedChains[0][0].Subject.CommonName)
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
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id, OrganizationalUnit: []string{tenant}},
		NotBefore: c.now().Add(-time.Minute), NotAfter: c.now().Add(c.Lifetime), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.CA, csr.PublicKey, c.CAKey)
	if err != nil {
		http.Error(w, "issuing failed", http.StatusInternalServerError)
		return
	}
	pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// tenantOf returns the tenant named in a verified runner certificate.
func (c *Control) tenantOf(r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return "", false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	c.mu.Lock()
	revoked := c.revoked[leaf.SerialNumber.String()]
	c.mu.Unlock()
	if revoked || len(leaf.Subject.OrganizationalUnit) != 1 {
		return "", false
	}
	return leaf.Subject.OrganizationalUnit[0], true
}

func (c *Control) poll(w http.ResponseWriter, r *http.Request) {
	tenant, ok := c.tenantOf(r)
	if !ok {
		http.Error(w, "runner certificate required", http.StatusUnauthorized)
		return
	}
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	deadline := time.Now().Add(time.Duration(min(max(wait, 0), 30)) * time.Second)
	for {
		c.mu.Lock()
		if q := c.queue[tenant]; len(q) > 0 {
			j := q[0]
			c.queue[tenant] = q[1:]
			c.mu.Unlock()
			json.NewEncoder(w).Encode(j)
			return
		}
		c.mu.Unlock()
		if time.Now().After(deadline) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-c.wake:
		case <-time.After(200 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
	}
}

func (c *Control) result(w http.ResponseWriter, r *http.Request) {
	tenant, ok := c.tenantOf(r)
	if !ok {
		http.Error(w, "runner certificate required", http.StatusUnauthorized)
		return
	}
	id := r.PathValue("id")
	c.mu.Lock()
	owner := c.owner[id]
	c.mu.Unlock()
	if owner != tenant {
		http.NotFound(w, r)
		return
	}
	var res Result
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&res); err != nil || res.JobID != id {
		http.Error(w, "bad result", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.Results[id] = res
	c.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
