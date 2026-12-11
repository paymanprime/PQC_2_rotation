package runner

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
)

// SaveIdentity writes the runner's certificate and key (0600) so a
// restarted runner does not need a new enrolment token.
func SaveIdentity(dir string, cfg *tls.Config) error {
	if len(cfg.Certificates) != 1 {
		return errors.New("no certificate")
	}
	c := cfg.Certificates[0]
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "runner.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "runner.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o600)
}

func LoadIdentity(dir string, roots *x509.CertPool) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "runner.crt"), filepath.Join(dir, "runner.key"))
	if err != nil {
		return nil, err
	}
	cfg := ChannelTLS(roots)
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	cfg.Certificates = []tls.Certificate{cert}
	return cfg, nil
}
