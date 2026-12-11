package chain

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

var (
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}    // id-ecPublicKey
	oidP256        = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7} // prime256v1 / secp256r1
)

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// IsP256 reports whether the certificate's subject public key is an
// elliptic-curve key on P-256. It reads the SubjectPublicKeyInfo directly
// (RFC 5480), so it does not depend on which keys crypto/x509 can parse.
func IsP256(c *x509.Certificate) bool {
	var spki subjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) != 0 {
		return false
	}
	if !spki.Algorithm.Algorithm.Equal(oidECPublicKey) {
		return false
	}
	var curve asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err != nil {
		return false
	}
	return curve.Equal(oidP256)
}

// KeyType describes a certificate's subject key for the result page.
func KeyType(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}
