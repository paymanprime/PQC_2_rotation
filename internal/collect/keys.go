package collect

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
)

func ecdsaBits(c *x509.Certificate) int {
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
		return k.Curve.Params().BitSize
	}
	return 0
}

func rsaBits(c *x509.Certificate) int {
	if k, ok := c.PublicKey.(*rsa.PublicKey); ok {
		return k.N.BitLen()
	}
	return 0
}
