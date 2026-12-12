package tokenkey

import (
	"encoding/base64"
	"fmt"
)

// ML-DSA tokens (S4.8). JOSE names the algorithms ML-DSA-44, ML-DSA-65
// and ML-DSA-87 and carries their public keys in the AKP ("algorithm key
// pair") key type, member "pub" (RFC 9964). The signature is pure ML-DSA
// over the JWS signing input. The template offers ML-DSA only where the
// token fits where it travels: TestMLDSATokens measures real tokens.

var mldsaPub = map[string]int{"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
var mldsaSig = map[string]int{"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}

// MLDSAJWK makes the key-set entry for an ML-DSA public key.
func MLDSAJWK(alg, kid string, pub []byte) (JWK, error) {
	n, ok := mldsaPub[alg]
	if !ok {
		return JWK{}, fmt.Errorf("unknown algorithm %q", alg)
	}
	if len(pub) != n {
		return JWK{}, fmt.Errorf("%s public keys are %d bytes, not %d", alg, n, len(pub))
	}
	return JWK{Kty: "AKP", Kid: kid, Use: "sig", Alg: alg, Pub: base64.RawURLEncoding.EncodeToString(pub)}, nil
}

// Carrier is a place a token travels, with the size it must fit.
type Carrier struct {
	Name     string
	Limit    int // bytes for the whole field
	Overhead int // bytes the field spends before the token
}

var Carriers = []Carrier{
	// RFC 6265, section 6.1: browsers should support cookies of at least
	// 4,096 bytes, counting name, value and attributes.
	{Name: "browser cookie", Limit: 4096, Overhead: len("session=") + len("; Path=/; Secure; HttpOnly; SameSite=Lax")},
	// nginx's default large_client_header_buffers is 4 8k: one header line
	// must fit in 8 KB.
	{Name: "Authorization header behind nginx defaults", Limit: 8192, Overhead: len("Authorization: Bearer ")},
}

// Fits says whether a token of n bytes fits a carrier.
func (c Carrier) Fits(n int) bool { return c.Overhead+n <= c.Limit }

// SignatureChars is the base64url length of an ML-DSA signature.
func SignatureChars(alg string) int { return base64.RawURLEncoding.EncodedLen(mldsaSig[alg]) }
