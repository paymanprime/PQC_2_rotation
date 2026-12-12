package gitlab

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Webhook verification. GitLab 19.1 signs deliveries when a signing token
// is configured: webhook-signature carries "v1,<base64 HMAC-SHA256>" over
// "{webhook-id}.{webhook-timestamp}.{body}", keyed by the token with its
// "whsec_" prefix removed and base64-decoded. Older instances only send the
// configured secret in plain text in X-Gitlab-Token, which proves the
// sender knows the secret but does not protect the body or stop replays.

var (
	ErrNoProof   = errors.New("webhook: neither a signature nor a token")
	ErrSignature = errors.New("webhook: signature does not verify")
	ErrStaleTime = errors.New("webhook: timestamp outside the allowed window")
	ErrToken     = errors.New("webhook: token does not match")
	ErrUnsigned  = errors.New("webhook: unsigned delivery for a hook that has a signing token")
)

// SigningKey decodes a "whsec_..." signing token.
func SigningKey(token string) ([]byte, error) {
	rest, ok := strings.CutPrefix(token, "whsec_")
	if !ok {
		return nil, errors.New("webhook: signing token lacks the whsec_ prefix")
	}
	return base64.StdEncoding.DecodeString(rest)
}

// Hook is what the product stored when it registered a webhook.
type Hook struct {
	SigningKeys  [][]byte // current and, during rotation, previous
	LegacyTokens []string // X-Gitlab-Token values; empty once signing is on
	Window       time.Duration
}

// Verify checks one delivery. If the hook has a signing key, an unsigned
// delivery is refused even if it carries a valid legacy token, so a
// leaked legacy token cannot be replayed after the move to signatures.
func (h Hook) Verify(hdr http.Header, body []byte, now time.Time) error {
	sig := hdr.Get("Webhook-Signature")
	if sig == "" {
		if len(h.SigningKeys) > 0 {
			return ErrUnsigned
		}
		tok := hdr.Get("X-Gitlab-Token")
		if tok == "" {
			return ErrNoProof
		}
		for _, t := range h.LegacyTokens {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(t)) == 1 {
				return nil
			}
		}
		return ErrToken
	}
	id, ts := hdr.Get("Webhook-Id"), hdr.Get("Webhook-Timestamp")
	sec, err := strconv.ParseInt(ts, 10, 64)
	if id == "" || err != nil {
		return ErrSignature
	}
	w := h.Window
	if w == 0 {
		w = 5 * time.Minute
	}
	if d := now.Sub(time.Unix(sec, 0)); d > w || d < -w {
		return ErrStaleTime
	}
	signed := []byte(id + "." + ts + "." + string(body))
	for _, key := range h.SigningKeys {
		m := hmac.New(sha256.New, key)
		m.Write(signed)
		want := m.Sum(nil)
		for _, part := range strings.Fields(sig) {
			v, b64, ok := strings.Cut(part, ",")
			if !ok || v != "v1" {
				continue
			}
			got, err := base64.StdEncoding.DecodeString(b64)
			if err == nil && hmac.Equal(got, want) {
				return nil
			}
		}
	}
	return ErrSignature
}

// Sign produces a webhook-signature value (for the fake and for tests).
func Sign(key []byte, id, ts string, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + ts + "." + string(body)))
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}
