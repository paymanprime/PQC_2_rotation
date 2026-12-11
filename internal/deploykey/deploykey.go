// Package deploykey inventories a repository's SSH deploy keys and replaces
// one without a gap: GitHub's deploy keys are immutable, so a replacement
// adds the new key, waits until the pipeline has used it, then deletes the
// old one. Listing needs the App's optional administration:read
// permission; replacing needs administration:write.
package deploykey

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/ghapp"
)

type Key struct {
	ID       int64  `json:"id"`
	Key      string `json:"key"`
	Title    string `json:"title"`
	ReadOnly bool   `json:"read_only"`
	Created  string `json:"created_at"`
}

type Finding struct {
	Repo     string `json:"repo"`
	KeyID    int64  `json:"key_id"`
	Title    string `json:"title"`
	Type     string `json:"type"`
	Bits     int    `json:"bits"`
	Write    bool   `json:"write_access"`
	Status   string `json:"status"` // replace-now, replace, keep
	Reason   string `json:"reason"`
	Priority int    `json:"priority"`
}

// Describe reads the algorithm and size from an OpenSSH public key line.
func Describe(line string) (typ string, bits int, err error) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", 0, errors.New("not an OpenSSH public key")
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return "", 0, err
	}
	read := func() ([]byte, error) {
		if len(blob) < 4 {
			return nil, errors.New("short key")
		}
		n := int(binary.BigEndian.Uint32(blob))
		if n > len(blob)-4 {
			return nil, errors.New("short key")
		}
		v := blob[4 : 4+n]
		blob = blob[4+n:]
		return v, nil
	}
	t, err := read()
	if err != nil {
		return "", 0, err
	}
	typ = string(t)
	if typ != f[0] {
		return "", 0, fmt.Errorf("key type %q does not match its blob %q", f[0], typ)
	}
	switch typ {
	case "ssh-rsa":
		if _, err := read(); err != nil { // e
			return "", 0, err
		}
		n, err := read()
		if err != nil {
			return "", 0, err
		}
		return typ, new(big.Int).SetBytes(n).BitLen(), nil
	case "ssh-dss":
		p, err := read()
		if err != nil {
			return "", 0, err
		}
		return typ, new(big.Int).SetBytes(p).BitLen(), nil
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return typ, 256, nil
	case "ecdsa-sha2-nistp384":
		return typ, 384, nil
	case "ecdsa-sha2-nistp521":
		return typ, 521, nil
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return typ, 256, nil
	}
	return typ, 0, nil
}

// Judge classifies one key. Keys that can write rank first: GitHub notes
// that a deploy key with write access can act as an administrator of the
// repository.
func Judge(repo string, k Key) Finding {
	f := Finding{Repo: repo, KeyID: k.ID, Title: k.Title, Write: !k.ReadOnly}
	typ, bits, err := Describe(k.Key)
	f.Type, f.Bits = typ, bits
	switch {
	case err != nil:
		f.Status, f.Reason = "replace", "unreadable key: "+err.Error()
	case typ == "ssh-dss":
		f.Status, f.Reason = "replace-now", "DSA: OpenSSH 10.0 removed it; clients upgrading will fail"
	case typ == "ssh-rsa" && bits < 2048:
		f.Status, f.Reason = "replace-now", fmt.Sprintf("RSA %d bits", bits)
	case typ == "ssh-rsa" && bits < 3072:
		f.Status, f.Reason = "replace", fmt.Sprintf("RSA %d bits: below the 3072 bits new keys should have", bits)
	default:
		f.Status, f.Reason = "keep", "classical but adequate; replaced with post-quantum login keys when both ends support them"
	}
	f.Priority = map[string]int{"replace-now": 0, "replace": 2, "keep": 4}[f.Status]
	if f.Write && f.Status != "keep" {
		f.Priority--
	}
	return f
}

func Inventory(ctx context.Context, c *ghapp.Client, owner, repo string) ([]Finding, error) {
	var keys []Key
	if err := c.Do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/keys?per_page=100", owner, repo), nil, &keys); err != nil {
		return nil, err
	}
	var out []Finding
	for _, k := range keys {
		out = append(out, Judge(owner+"/"+repo, k))
	}
	return out, nil
}

// Replacement is the state of one replacement, kept by the platform.
type Replacement struct {
	Repo     string `json:"repo"`
	OldID    int64  `json:"old_id"`
	NewID    int64  `json:"new_id,omitempty"`
	Stage    string `json:"stage"` // added, confirmed, done
	ReadOnly bool   `json:"read_only"`
}

// Add publishes the new public key with the old key's access, keeping the
// old one. The new private key was generated where the pipeline keeps its
// secrets (by the customer or the runner); the platform never sees it.
func Add(ctx context.Context, c *ghapp.Client, owner, repo string, old Key, newPub, title string) (Replacement, error) {
	if typ, _, err := Describe(newPub); err != nil || typ == "ssh-dss" {
		return Replacement{}, fmt.Errorf("new key unusable: %v %s", err, typ)
	}
	var k Key
	if err := c.Do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/keys", owner, repo),
		map[string]any{"title": title, "key": newPub, "read_only": old.ReadOnly}, &k); err != nil {
		return Replacement{}, err
	}
	return Replacement{Repo: owner + "/" + repo, OldID: old.ID, NewID: k.ID, Stage: "added", ReadOnly: old.ReadOnly}, nil
}

// Finish deletes the old key. It refuses until a person (or the runner,
// from the pipeline's log) has confirmed that the pipeline succeeded with
// the new key.
func Finish(ctx context.Context, c *ghapp.Client, owner, repo string, r Replacement, confirmed bool) (Replacement, error) {
	if r.Stage != "added" || !confirmed {
		return r, errors.New("the pipeline has not been confirmed to work with the new key")
	}
	if err := c.Do(ctx, http.MethodDelete, fmt.Sprintf("/repos/%s/%s/keys/%d", owner, repo, r.OldID), nil, nil); err != nil && !ghapp.IsStatus(err, 404) {
		return r, err
	}
	r.Stage = "done"
	return r, nil
}
