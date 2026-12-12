package ghapp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// FileChange is one file of a change. Before is the content the change was
// computed from; if the default branch no longer has it, the change is stale
// and nothing is written.
type FileChange struct {
	Path         string
	Before       string
	BeforeSHA256 string // used when Before is empty: the platform keeps hashes, not contents
	After        string
}

// CheckRun is the verification result posted on the change's commit.
type CheckRun struct {
	Name       string // "Rotation Autopilot verification"
	Conclusion string // success, failure, neutral, action_required
	Title      string
	Summary    string
	Text       string
}

// ChangeRequest is everything needed to propose one change.
type ChangeRequest struct {
	Owner, Repo   string
	Branch        string // autopilot/<change id>; never the default branch
	Title, Body   string
	CommitMessage string
	Files         []FileChange
	Check         *CheckRun
	Labels        []string // added to the pull request (an agent's change is labelled so)
	// PriorCommit is the commit this app last put on Branch, if any. The
	// branch is moved only if it still points there, so a person's commits
	// on the branch are never overwritten.
	PriorCommit string
}

// Opened describes the result.
type Opened struct {
	Branch     string
	BaseSHA    string
	CommitSHA  string
	PR         int
	PRCreated  bool
	CheckRunID int64
	Note       string
}

var (
	ErrStale    = errors.New("the default branch has changed under the change: re-plan")
	ErrWorkflow = errors.New("changes to workflow files are never proposed")
	ErrHuman    = errors.New("the branch has commits the app did not make: left alone")
)

func esc(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// OpenChange proposes a change: it checks each file against the default
// branch, writes blobs, a tree and a commit through the Git database API,
// points the app's branch at the commit, opens or updates the pull request
// and posts the check run. It never pushes to the default branch and never
// merges. A retry with the same request repeats no step that took effect.
func OpenChange(ctx context.Context, c *Client, req ChangeRequest) (Opened, error) {
	out := Opened{Branch: req.Branch}
	repo := "/repos/" + url.PathEscape(req.Owner) + "/" + url.PathEscape(req.Repo)
	var meta struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := c.Do(ctx, http.MethodGet, repo, nil, &meta); err != nil {
		return out, err
	}
	if req.Branch == "" || req.Branch == meta.DefaultBranch || !strings.HasPrefix(req.Branch, "autopilot/") {
		return out, fmt.Errorf("refusing branch %q", req.Branch)
	}
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := c.Do(ctx, http.MethodGet, repo+"/git/ref/heads/"+esc(meta.DefaultBranch), nil, &ref); err != nil {
		return out, err
	}
	out.BaseSHA = ref.Object.SHA
	var base struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if err := c.Do(ctx, http.MethodGet, repo+"/git/commits/"+out.BaseSHA, nil, &base); err != nil {
		return out, err
	}

	type entry struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
	}
	var entries []entry
	for _, f := range req.Files {
		clean := path.Clean(f.Path)
		if clean != f.Path || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") {
			return out, fmt.Errorf("bad path %q", f.Path)
		}
		if strings.HasPrefix(clean, ".github/workflows/") {
			return out, ErrWorkflow
		}
		var cur struct {
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
		}
		if err := c.Do(ctx, http.MethodGet, repo+"/contents/"+esc(clean)+"?ref="+out.BaseSHA, nil, &cur); err != nil {
			return out, err
		}
		have, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(cur.Content, "\n", ""))
		sum := sha256.Sum256(have)
		match := string(have) == f.Before
		if f.Before == "" && f.BeforeSHA256 != "" {
			match = hex.EncodeToString(sum[:]) == f.BeforeSHA256
		}
		if err != nil || cur.Encoding != "base64" || !match {
			return out, fmt.Errorf("%w: %s", ErrStale, clean)
		}
		mode, err := fileMode(ctx, c, repo, base.Tree.SHA, clean)
		if err != nil {
			return out, err
		}
		var blob struct {
			SHA string `json:"sha"`
		}
		if err := c.Do(ctx, http.MethodPost, repo+"/git/blobs",
			map[string]string{"content": base64.StdEncoding.EncodeToString([]byte(f.After)), "encoding": "base64"}, &blob); err != nil {
			return out, err
		}
		entries = append(entries, entry{clean, mode, "blob", blob.SHA})
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if err := c.Do(ctx, http.MethodPost, repo+"/git/trees", map[string]any{"base_tree": base.Tree.SHA, "tree": entries}, &tree); err != nil {
		return out, err
	}

	// Reuse the prior commit when it already has this tree on this base:
	// a retry after a failure further down must not make a second commit.
	if req.PriorCommit != "" {
		var prior struct {
			Tree struct {
				SHA string `json:"sha"`
			} `json:"tree"`
			Parents []struct {
				SHA string `json:"sha"`
			} `json:"parents"`
		}
		if err := c.Do(ctx, http.MethodGet, repo+"/git/commits/"+req.PriorCommit, nil, &prior); err == nil &&
			prior.Tree.SHA == tree.SHA && len(prior.Parents) == 1 && prior.Parents[0].SHA == out.BaseSHA {
			out.CommitSHA = req.PriorCommit
		}
	}
	if out.CommitSHA == "" {
		var commit struct {
			SHA string `json:"sha"`
		}
		// No author or committer: GitHub attributes the commit to the app.
		if err := c.Do(ctx, http.MethodPost, repo+"/git/commits",
			map[string]any{"message": req.CommitMessage, "tree": tree.SHA, "parents": []string{out.BaseSHA}}, &commit); err != nil {
			return out, err
		}
		out.CommitSHA = commit.SHA
	}

	// Point the branch at the commit.
	var branch struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err := c.Do(ctx, http.MethodGet, repo+"/git/ref/heads/"+esc(req.Branch), nil, &branch)
	switch {
	case IsStatus(err, http.StatusNotFound):
		if err := c.Do(ctx, http.MethodPost, repo+"/git/refs",
			map[string]string{"ref": "refs/heads/" + req.Branch, "sha": out.CommitSHA}, nil); err != nil {
			return out, err
		}
	case err != nil:
		return out, err
	case branch.Object.SHA == out.CommitSHA:
		// already there: a retry
	case branch.Object.SHA == req.PriorCommit && req.PriorCommit != "":
		if err := c.Do(ctx, http.MethodPatch, repo+"/git/refs/heads/"+esc(req.Branch),
			map[string]any{"sha": out.CommitSHA, "force": true}, nil); err != nil {
			return out, err
		}
	default:
		return out, ErrHuman
	}

	// Open the pull request, or update the one already open.
	var open []struct {
		Number int `json:"number"`
	}
	q := url.Values{"head": {req.Owner + ":" + req.Branch}, "state": {"open"}}
	if err := c.Do(ctx, http.MethodGet, repo+"/pulls?"+q.Encode(), nil, &open); err != nil {
		return out, err
	}
	if len(open) > 0 {
		out.PR = open[0].Number
		if err := c.Do(ctx, http.MethodPatch, fmt.Sprintf("%s/pulls/%d", repo, out.PR),
			map[string]string{"title": req.Title, "body": req.Body}, nil); err != nil {
			return out, err
		}
	} else {
		var pr struct {
			Number int `json:"number"`
		}
		if err := c.Do(ctx, http.MethodPost, repo+"/pulls",
			map[string]string{"title": req.Title, "head": req.Branch, "base": meta.DefaultBranch, "body": req.Body}, &pr); err != nil {
			return out, err
		}
		out.PR, out.PRCreated = pr.Number, true
	}

	if len(req.Labels) > 0 {
		// Labels go through the issues API; pull_requests write suffices on a pull request.
		if err := c.Do(ctx, http.MethodPost, fmt.Sprintf("%s/issues/%d/labels", repo, out.PR), map[string]any{"labels": req.Labels}, nil); err != nil {
			return out, err
		}
	}
	if req.Check != nil {
		var run struct {
			ID int64 `json:"id"`
		}
		if err := c.Do(ctx, http.MethodPost, repo+"/check-runs", map[string]any{
			"name": req.Check.Name, "head_sha": out.CommitSHA, "status": "completed", "conclusion": req.Check.Conclusion,
			"output": map[string]string{"title": req.Check.Title, "summary": req.Check.Summary, "text": req.Check.Text},
		}, &run); err != nil {
			return out, err
		}
		out.CheckRunID = run.ID
	}
	return out, nil
}

// fileMode walks the tree one level at a time to find a file's mode, so a
// script keeps its executable bit. It reads only the directories on the path,
// which stays cheap in large repositories.
func fileMode(ctx context.Context, c *Client, repo, treeSHA, p string) (string, error) {
	parts := strings.Split(p, "/")
	for i, name := range parts {
		var t struct {
			Tree []struct {
				Path string `json:"path"`
				Mode string `json:"mode"`
				Type string `json:"type"`
				SHA  string `json:"sha"`
			} `json:"tree"`
		}
		if err := c.Do(ctx, http.MethodGet, repo+"/git/trees/"+treeSHA, nil, &t); err != nil {
			return "", err
		}
		found := false
		for _, e := range t.Tree {
			if e.Path != name {
				continue
			}
			if i == len(parts)-1 {
				if e.Type != "blob" || (e.Mode != "100644" && e.Mode != "100755") {
					return "", fmt.Errorf("%s is not a regular file (mode %s)", p, e.Mode)
				}
				return e.Mode, nil
			}
			treeSHA, found = e.SHA, true
			break
		}
		if !found {
			return "", fmt.Errorf("%s: not found in the base tree", p)
		}
	}
	return "", fmt.Errorf("%s: empty path", p)
}

// Comment posts a comment on a pull request (pull requests are issues to
// GitHub's comments API).
func Comment(ctx context.Context, c *Client, owner, repo string, number int, body string) error {
	return c.Do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(repo), number),
		map[string]string{"body": body}, nil)
}

// ReadFile returns a file's content on the default branch.
func ReadFile(ctx context.Context, c *Client, owner, repo, p string) (string, error) {
	clean := path.Clean(p)
	if clean != p || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") {
		return "", fmt.Errorf("bad path %q", p)
	}
	var cur struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if err := c.Do(ctx, http.MethodGet, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/contents/"+esc(clean), nil, &cur); err != nil {
		return "", err
	}
	if cur.Encoding != "base64" {
		return "", fmt.Errorf("%s: not a file", p)
	}
	b, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(cur.Content, "\n", ""))
	return string(b), err
}
