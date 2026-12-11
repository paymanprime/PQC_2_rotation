package lab

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// PeerResult is what the client library reports about one connection.
type PeerResult struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Version string `json:"version,omitempty"`
	Cipher  string `json:"cipher,omitempty"`
	ALPN    string `json:"alpn,omitempty"`
	Chain   string `json:"chain,omitempty"` // SHA-256 over the DER certificates, when the peer exposes them
	OCSP    bool   `json:"ocsp,omitempty"`
}

// Peer is one client build with one offer.
type Peer interface {
	Name() string
	Connect(ctx context.Context, addr, serverName string) PeerResult
}

// GoPeer is crypto/tls from the toolchain that builds the lab. Curves nil
// means the library default; crypto/tls uses its own order, so an offer is
// a set of groups.
type GoPeer struct {
	Label  string
	Curves []tls.CurveID
	Roots  *x509.CertPool
	ALPN   []string
}

func (p GoPeer) Name() string { return p.Label }

func (p GoPeer) Connect(ctx context.Context, addr, serverName string) PeerResult {
	d := tls.Dialer{Config: &tls.Config{ServerName: serverName, RootCAs: p.Roots, CurvePreferences: p.Curves, NextProtos: p.ALPN}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return PeerResult{Error: err.Error()}
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	h := sha256.New()
	for _, cert := range st.PeerCertificates {
		h.Write(cert.Raw)
	}
	return PeerResult{OK: true, Version: tls.VersionName(st.Version), Cipher: tls.CipherSuiteName(st.CipherSuite),
		ALPN: st.NegotiatedProtocol, Chain: hex.EncodeToString(h.Sum(nil))[:16], OCSP: len(st.OCSPResponse) > 0}
}

// OpenSSLPeer runs `openssl s_client` from a given build. Groups empty means
// the build's default list.
type OpenSSLPeer struct {
	Label  string
	Bin    string // path to the openssl of the pinned build
	Groups string
	CAFile string
}

func (p OpenSSLPeer) Name() string { return p.Label }

func (p OpenSSLPeer) Connect(ctx context.Context, addr, serverName string) PeerResult {
	args := []string{"s_client", "-connect", addr, "-servername", serverName, "-brief", "-verify_return_error", "-CAfile", p.CAFile}
	if p.Groups != "" {
		args = append(args, "-groups", p.Groups)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.Bin, args...)
	cmd.Stdin = strings.NewReader("") // close at once after the handshake
	out, err := cmd.CombinedOutput()
	s := string(out)
	r := PeerResult{OK: strings.Contains(s, "CONNECTION ESTABLISHED") && strings.Contains(s, "Verification: OK")}
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, "Protocol version: "); ok {
			r.Version = strings.Replace(strings.TrimSpace(v), "TLSv", "TLS ", 1)
		}
		if v, ok := strings.CutPrefix(l, "Ciphersuite: "); ok {
			r.Cipher = strings.TrimSpace(v)
		}
	}
	if !r.OK {
		r.Error = fmt.Sprintf("%v: %s", err, lastLine(s))
	}
	return r
}

func lastLine(s string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	return ls[len(ls)-1]
}

// FallbackPeer models a client that, after a failed handshake, retries
// with a smaller offer, as some browsers and HTTP libraries did for TLS
// version intolerance. V4 must catch it: an attacker who makes the first
// attempt fail gets a classical session from the second.
type FallbackPeer struct {
	Label    string
	First    Peer
	Fallback Peer
}

func (p FallbackPeer) Name() string { return p.Label }

func (p FallbackPeer) Connect(ctx context.Context, addr, serverName string) PeerResult {
	if r := p.First.Connect(ctx, addr, serverName); r.OK {
		return r
	}
	return p.Fallback.Connect(ctx, addr, serverName)
}
