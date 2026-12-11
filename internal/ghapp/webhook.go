package ghapp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
)

// VerifySignature checks X-Hub-Signature-256: "sha256=" followed by the hex
// HMAC-SHA256 of the raw body under the webhook secret, compared in constant
// time. Any of several secrets may match, so the secret can be rotated
// without dropping deliveries.
func VerifySignature(secrets [][]byte, body []byte, header string) bool {
	hexsig, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	got, err := hex.DecodeString(hexsig)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	for _, s := range secrets {
		m := hmac.New(sha256.New, s)
		m.Write(body)
		if hmac.Equal(m.Sum(nil), got) {
			return true
		}
	}
	return false
}

// Event is one verified delivery.
type Event struct {
	Delivery string // X-GitHub-Delivery, unique per delivery and reused on redelivery
	Name     string // X-GitHub-Event
	Body     []byte
}

// Receiver is the webhook endpoint. It verifies before parsing anything,
// records the delivery identifier so a redelivery is processed once, and
// hands the event to Enqueue, which must be quick: GitHub expects an answer
// within ten seconds, so the work itself happens in jobs.
type Receiver struct {
	Secrets [][]byte
	MaxBody int64 // GitHub caps payloads at 25 MB
	// FirstSeen records the delivery and reports whether it is new.
	FirstSeen func(ctx context.Context, delivery string) (bool, error)
	Enqueue   func(ctx context.Context, e Event) error
}

func (rc *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, rc.MaxBody+1))
	if err != nil || int64(len(body)) > rc.MaxBody {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if !VerifySignature(rc.Secrets, body, r.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	e := Event{Delivery: r.Header.Get("X-GitHub-Delivery"), Name: r.Header.Get("X-GitHub-Event"), Body: body}
	if e.Delivery == "" || e.Name == "" {
		http.Error(w, "missing delivery headers", http.StatusBadRequest)
		return
	}
	first, err := rc.FirstSeen(r.Context(), e.Delivery)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable) // GitHub can redeliver
		return
	}
	if first {
		if err := rc.Enqueue(r.Context(), e); err != nil {
			http.Error(w, "queue unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

// Payload types: only the fields the platform uses.

type Account struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"`
}

type Installation struct {
	ID      int64   `json:"id"`
	Account Account `json:"account"`
}

type Repository struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

type InstallationEvent struct {
	Action       string       `json:"action"` // created, deleted, suspend, unsuspend, new_permissions_accepted
	Installation Installation `json:"installation"`
	Repositories []Repository `json:"repositories"`
}

type InstallationReposEvent struct {
	Action       string       `json:"action"` // added, removed
	Installation Installation `json:"installation"`
	Added        []Repository `json:"repositories_added"`
	Removed      []Repository `json:"repositories_removed"`
}

type PushEvent struct {
	Ref          string       `json:"ref"`
	After        string       `json:"after"`
	Repository   Repository   `json:"repository"`
	Installation Installation `json:"installation"`
}

type PullRequestEvent struct {
	Action      string `json:"action"` // opened, closed, synchronize, edited ...
	PullRequest struct {
		Number         int    `json:"number"`
		Merged         bool   `json:"merged"`
		MergeCommitSHA string `json:"merge_commit_sha"`
		Head           struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"head"`
	} `json:"pull_request"`
	Repository   Repository   `json:"repository"`
	Installation Installation `json:"installation"`
}
