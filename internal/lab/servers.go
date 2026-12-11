package lab

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// PKI is a lab CA with one server certificate, as PEM files in Dir.
type PKI struct {
	Dir      string
	CAFile   string
	CertFile string
	KeyFile  string
	Roots    *x509.CertPool
	Cert     tls.Certificate
}

// NewPKI makes a P-384 CA and a P-256 leaf for name.
func NewPKI(dir, name string) (*PKI, error) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Now()
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lab CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	ca, _ := x509.ParseCertificate(caDER)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, lt, ca, k.Public(), caKey)
	if err != nil {
		return nil, err
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	p := &PKI{Dir: dir, CAFile: filepath.Join(dir, "ca.pem"), CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem"), Roots: x509.NewCertPool()}
	p.Roots.AddCert(ca)
	os.WriteFile(p.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)
	os.WriteFile(p.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(p.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	p.Cert, err = tls.LoadX509KeyPair(p.CertFile, p.KeyFile)
	return p, err
}

// GoServer serves TLS with crypto/tls and the given curves (nil: default).
func GoServer(p *PKI, curves []tls.CurveID) (addr string, stop func(), err error) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{p.Cert}, CurvePreferences: curves})
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }, nil
}

func freePort() int {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitPort(addr string, d time.Duration) error {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%s did not open", addr)
}

// NginxTest runs `nginx -t` on a minimal configuration with the given
// ssl_ecdh_curve value ("" leaves the directive out) and returns nginx's
// verdict and output: the precondition check run before any candidate.
func NginxTest(bin string, p *PKI, curves string) (bool, string) {
	dir, _ := os.MkdirTemp(p.Dir, "nginx-t-")
	conf := nginxConf(dir, p, freePort(), curves)
	out, err := exec.Command(bin, "-t", "-p", dir, "-c", conf, "-e", filepath.Join(dir, "error.log")).CombinedOutput()
	return err == nil, string(out)
}

func nginxConf(dir string, p *PKI, port int, curves string) string {
	ecdh := ""
	if curves != "" {
		ecdh = "ssl_ecdh_curve " + curves + ";"
	}
	conf := fmt.Sprintf(`daemon off;
master_process off;
user root;
pid %[1]s/nginx.pid;
error_log %[1]s/error.log;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path %[1]s/tmp;
    server {
        listen 127.0.0.1:%[2]d ssl;
        server_name lab.example.test;
        ssl_certificate %[3]s;
        ssl_certificate_key %[4]s;
        ssl_protocols TLSv1.2 TLSv1.3;
        %[5]s
        location / { return 204; }
    }
}
`, dir, port, p.CertFile, p.KeyFile, ecdh)
	path := filepath.Join(dir, "nginx.conf")
	os.WriteFile(path, []byte(conf), 0o644)
	return path
}

// Nginx runs nginx with the configuration and returns its address.
func Nginx(ctx context.Context, bin string, p *PKI, curves string) (string, func(), error) {
	dir, _ := os.MkdirTemp(p.Dir, "nginx-")
	port := freePort()
	conf := nginxConf(dir, p, port, curves)
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "-p", dir, "-c", conf, "-e", filepath.Join(dir, "error.log"))
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	if err := waitPort(addr, 5*time.Second); err != nil {
		cmd.Process.Kill()
		return "", nil, fmt.Errorf("%v: %s", err, stderr.String())
	}
	return addr, func() { cmd.Process.Kill(); cmd.Wait() }, nil
}

// SSHD runs OpenSSH's server with the given extra configuration lines on a
// free port. It needs root (privilege separation) and returns the address.
func SSHD(ctx context.Context, sshd, keygen, dir, extra string) (string, func(), error) {
	hk := filepath.Join(dir, "host_ed25519")
	if _, err := os.Stat(hk); err != nil {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hk).CombinedOutput(); err != nil {
			return "", nil, fmt.Errorf("ssh-keygen: %v %s", err, out)
		}
	}
	os.MkdirAll("/run/sshd", 0o755)
	port := freePort()
	cfg := filepath.Join(dir, fmt.Sprintf("sshd_config_%d", port))
	os.WriteFile(cfg, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile none\nUsePAM no\nAuthenticationMethods publickey\n%s\n", port, hk, extra)), 0o600)
	if out, err := exec.Command(sshd, "-t", "-f", cfg).CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("sshd -t: %s", bytes.TrimSpace(out))
	}
	cmd := exec.CommandContext(ctx, sshd, "-D", "-e", "-f", cfg)
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	if err := waitPort(addr, 5*time.Second); err != nil {
		cmd.Process.Kill()
		return "", nil, err
	}
	return addr, func() { cmd.Process.Kill(); cmd.Wait() }, nil
}

// NginxLogged runs nginx with an access log in the given format and the
// error log at level info, where nginx records handshakes clients caused
// to fail. It returns the address and the two log paths.
func NginxLogged(ctx context.Context, bin string, p *PKI, curves, logFormat string) (addr, access, errlog string, stop func(), err error) {
	dir, _ := os.MkdirTemp(p.Dir, "nginx-log-")
	port := freePort()
	conf := nginxConf(dir, p, port, curves)
	b, _ := os.ReadFile(conf)
	access, errlog = filepath.Join(dir, "access.log"), filepath.Join(dir, "error.log")
	s := strings.Replace(string(b), "access_log off;", fmt.Sprintf("log_format tap '%s';\n    access_log %s tap;", logFormat, access), 1)
	s = strings.Replace(s, "error_log "+dir+"/error.log;", "error_log "+errlog+" info;", 1)
	os.WriteFile(conf, []byte(s), 0o644)
	cmd := exec.CommandContext(ctx, bin, "-p", dir, "-c", conf, "-e", errlog)
	if err := cmd.Start(); err != nil {
		return "", "", "", nil, err
	}
	addr = "127.0.0.1:" + strconv.Itoa(port)
	if err := waitPort(addr, 5*time.Second); err != nil {
		cmd.Process.Kill()
		return "", "", "", nil, err
	}
	return addr, access, errlog, func() { cmd.Process.Kill(); cmd.Wait() }, nil
}

// SSHDLogged is SSHD with the server's log written to a file.
func SSHDLogged(ctx context.Context, sshd, keygen, dir, extra, logFile string) (string, func(), error) {
	hk := filepath.Join(dir, "host_ed25519")
	if _, err := os.Stat(hk); err != nil {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hk).CombinedOutput(); err != nil {
			return "", nil, fmt.Errorf("ssh-keygen: %v %s", err, out)
		}
	}
	os.MkdirAll("/run/sshd", 0o755)
	port := freePort()
	cfg := filepath.Join(dir, fmt.Sprintf("sshd_config_%d", port))
	os.WriteFile(cfg, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile none\nUsePAM no\nAuthenticationMethods publickey\n%s\n", port, hk, extra)), 0o600)
	cmd := exec.CommandContext(ctx, sshd, "-D", "-E", logFile, "-f", cfg)
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	if err := waitPort(addr, 5*time.Second); err != nil {
		cmd.Process.Kill()
		return "", nil, err
	}
	return addr, func() { cmd.Process.Kill(); cmd.Wait() }, nil
}
