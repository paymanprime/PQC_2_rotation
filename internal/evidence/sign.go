package evidence

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
)

func sha512_384(b []byte) []byte { h := sha512.Sum384(b); return h[:] }

// MessageSigner signs a whole message (ML-DSA in KMS takes RAW messages of
// up to 4,096 bytes; a canonical head is about 200).
type MessageSigner interface {
	SignMessage(ctx context.Context, msg []byte) ([]byte, error)
}

// SignHead signs the canonical head with both keys.
func SignHead(ctx context.Context, h Head, p384 crypto.Signer, mldsa MessageSigner) (SignedHead, error) {
	hb, err := CanonicalValue(h)
	if err != nil {
		return SignedHead{}, err
	}
	sh := SignedHead{Head: h}
	if sh.ECDSAP384, err = p384.Sign(rand.Reader, sha512_384(hb), crypto.SHA384); err != nil {
		return sh, err
	}
	if sh.MLDSA65, err = mldsa.SignMessage(ctx, hb); err != nil {
		return sh, err
	}
	return sh, nil
}

// LocalMLDSA signs with an ML-DSA key in this process: for tests and for
// the lab, never for production heads, whose key stays in KMS.
type LocalMLDSA struct{ Key *mldsa.PrivateKey }

func (l LocalMLDSA) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	return l.Key.Sign(rand.Reader, msg, &mldsa.Options{})
}
