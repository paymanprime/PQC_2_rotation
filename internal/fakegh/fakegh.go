// Package fakegh is an in-memory stand-in for the parts of GitHub the
// platform uses, strict where GitHub is strict: app JWTs are verified with
// the app's public key and the ten-minute limit; installation tokens carry
// the repositories and permissions they were issued for and every endpoint
// checks them; workflow files cannot be changed without the workflows
// permission; the default branch is protected. It exists for tests.
package fakegh

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type tokenInfo struct {
	inst    int64
	repos   map[string]bool // empty: all the installation's repositories
	perms   map[string]string
	expires time.Time
	user    int64 // non-zero for user tokens
}

type Installation struct {
	ID      int64
	Account string
	Repos   map[string]bool
	Perms   map[string]string // granted to the app on this installation
}

type treeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

type commit struct {
	Tree    string
	Parents []string
	Message string
}

type PR struct {
	Number int
	Head   string
	Base   string
	Title  string
	Body   string
	State  string
	Labels []string
}

type CheckRun struct {
	ID         int64
	HeadSHA    string
	Name       string
	Conclusion string
	Title      string
}

type Repo struct {
	Owner, Name   string
	DefaultBranch string
	refs          map[string]string // branch -> commit
	blobs         map[string][]byte
	trees         map[string][]treeEntry
	commits       map[string]commit
	PRs           []*PR
	Checks        []CheckRun
	DeployKeys    []DeployKey
	Comments      []Comment
}

// Comment is a comment on an issue or pull request.
type Comment struct {
	Number int    `json:"number"`
	Body   string `json:"body"`
}

// DeployKey is a repository's SSH deploy key. GitHub's deploy keys are
// immutable: replacing one is adding a new key and deleting the old.
type DeployKey struct {
	ID        int64  `json:"id"`
	Key       string `json:"key"`
	Title     string `json:"title"`
	ReadOnly  bool   `json:"read_only"`
	CreatedAt string `json:"created_at"`
}

// Server is the fake. Field access from tests must hold Mu.
type Server struct {
	Mu        sync.Mutex
	AppID     string
	AppKey    *rsa.PublicKey
	Now       func() time.Time
	Insts     map[int64]*Installation
	Repos     map[string]*Repo // "owner/name"
	tokens    map[string]*tokenInfo
	codes     map[string]int64 // OAuth code -> user
	Users     map[int64]string // id -> login
	UserInsts map[int64][]int64
	// Limits: after this many mutating requests per token, answer 403 with
	// Retry-After once (simulating a secondary limit). Zero disables.
	SecondaryEvery int
	mutations      map[string]int
	Requests       []string // "METHOD path" log, for assertions
	Versions       []string // X-GitHub-Api-Version of each API request ("" when absent)
	ClientSecret   string
	nextID         int64
	// Deliveries is the App's delivery log, newest first; Redelivered
	// lists the attempt IDs the App asked to redeliver.
	Deliveries  []map[string]any
	Redelivered []int64
	TS          *httptest.Server
}

func New(appID string, key *rsa.PublicKey) *Server {
	s := &Server{AppID: appID, AppKey: key, Now: time.Now, Insts: map[int64]*Installation{}, Repos: map[string]*Repo{},
		tokens: map[string]*tokenInfo{}, codes: map[string]int64{}, Users: map[int64]string{}, UserInsts: map[int64][]int64{},
		mutations: map[string]int{}, ClientSecret: "shh", nextID: 100}
	s.TS = httptest.NewServer(s)
	return s
}

func (s *Server) Close() { s.TS.Close() }

func sha(kind string, b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", kind, len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// AddRepo creates a repository with one commit on main holding files
// (path -> content; a path ending in "*" is executable).
func (s *Server) AddRepo(inst int64, owner, name string, files map[string]string) *Repo {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	r := &Repo{Owner: owner, Name: name, DefaultBranch: "main", refs: map[string]string{}, blobs: map[string][]byte{},
		trees: map[string][]treeEntry{}, commits: map[string]commit{}}
	flat := map[string]treeEntry{}
	for p, content := range files {
		mode := "100644"
		if strings.HasSuffix(p, "*") {
			p, mode = strings.TrimSuffix(p, "*"), "100755"
		}
		b := []byte(content)
		id := sha("blob", b)
		r.blobs[id] = b
		flat[p] = treeEntry{Path: p, Mode: mode, Type: "blob", SHA: id}
	}
	root := r.buildTree(flat)
	c := r.addCommit(commit{Tree: root, Message: "initial"})
	r.refs["main"] = c
	s.Repos[owner+"/"+name] = r
	s.Insts[inst].Repos[name] = true
	return r
}

// buildTree turns flat paths into nested trees and returns the root.
func (r *Repo) buildTree(flat map[string]treeEntry) string {
	dirs := map[string]map[string]treeEntry{"": {}}
	var paths []string
	for p := range flat {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		e := flat[p]
		dir, base := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		e.Path = base
		if dirs[dir] == nil {
			dirs[dir] = map[string]treeEntry{}
		}
		dirs[dir][base] = e
		for d := dir; d != ""; {
			parent, b := path.Split(d)
			parent = strings.TrimSuffix(parent, "/")
			if dirs[parent] == nil {
				dirs[parent] = map[string]treeEntry{}
			}
			if _, ok := dirs[parent][b]; !ok {
				dirs[parent][b] = treeEntry{Path: b, Mode: "040000", Type: "tree"}
			}
			d = parent
		}
	}
	var write func(dir string) string
	write = func(dir string) string {
		var es []treeEntry
		for name, e := range dirs[dir] {
			if e.Type == "tree" {
				sub := name
				if dir != "" {
					sub = dir + "/" + name
				}
				e.SHA = write(sub)
			}
			es = append(es, e)
		}
		sort.Slice(es, func(i, j int) bool { return es[i].Path < es[j].Path })
		b, _ := json.Marshal(es)
		id := sha("tree", b)
		r.trees[id] = es
		return id
	}
	return write("")
}

func (r *Repo) addCommit(c commit) string {
	b, _ := json.Marshal(c)
	id := sha("commit", b)
	r.commits[id] = c
	return id
}

// Flatten lists the files of a commit (path -> content), for assertions.
func (r *Repo) Flatten(commitSHA string) map[string]string {
	out := map[string]string{}
	var walk func(tree, prefix string)
	walk = func(tree, prefix string) {
		for _, e := range r.trees[tree] {
			if e.Type == "tree" {
				walk(e.SHA, prefix+e.Path+"/")
			} else {
				out[prefix+e.Path] = string(r.blobs[e.SHA])
			}
		}
	}
	walk(r.commits[commitSHA].Tree, "")
	return out
}

func (r *Repo) Ref(branch string) string { return r.refs[branch] }

func (r *Repo) ModeOf(commitSHA, p string) string {
	tree := r.commits[commitSHA].Tree
	parts := strings.Split(p, "/")
	for i, name := range parts {
		for _, e := range r.trees[tree] {
			if e.Path == name {
				if i == len(parts)-1 {
					return e.Mode
				}
				tree = e.SHA
			}
		}
	}
	return ""
}

// PushHuman adds a commit by a person on a branch (for the "never overwrite
// a person's commits" test).
func (s *Server) PushHuman(full, branch, p, content string) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	r := s.Repos[full]
	parent := r.refs[branch]
	flat := map[string]treeEntry{}
	for fp, c := range r.Flatten(parent) {
		b := []byte(c)
		id := sha("blob", b)
		r.blobs[id] = b
		flat[fp] = treeEntry{Path: fp, Mode: r.ModeOf(parent, fp), Type: "blob", SHA: id}
	}
	b := []byte(content)
	id := sha("blob", b)
	r.blobs[id] = b
	flat[p] = treeEntry{Path: p, Mode: "100644", Type: "blob", SHA: id}
	r.refs[branch] = r.addCommit(commit{Tree: r.buildTree(flat), Parents: []string{parent}, Message: "human"})
}

// Merge merges a pull request the way a person would with a merge commit:
// the default branch gets a commit whose tree is the head branch's. It
// returns the merge commit and the head branch, for the webhook.
func (s *Server) Merge(full string, number int) (sha, head string) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	r := s.Repos[full]
	pr := r.PRs[number-1]
	base, tip := r.refs[r.DefaultBranch], r.refs[pr.Head]
	m := r.addCommit(commit{Tree: r.commits[tip].Tree, Parents: []string{base, tip}, Message: fmt.Sprintf("Merge pull request #%d", number)})
	r.refs[r.DefaultBranch] = m
	pr.State = "merged"
	return m, pr.Head
}

// --- HTTP ---

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"message": msg})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.Requests = append(s.Requests, r.Method+" "+r.URL.Path)
	p := r.URL.Path
	switch {
	case r.Method == "POST" && p == "/login/oauth/access_token":
		s.oauthToken(w, r)
		return
	case strings.HasPrefix(p, "/_codeload/"):
		s.codeload(w, r)
		return
	}
	// GitHub answers an unknown API version with 400 and one no longer
	// supported with 410; no header means 2022-11-28.
	switch v := r.Header.Get("X-GitHub-Api-Version"); v {
	case "", "2022-11-28", "2026-03-10":
		s.Versions = append(s.Versions, v)
	default:
		fail(w, 400, "Invalid API version: "+v)
		return
	}
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if strings.HasPrefix(p, "/app/") {
		if err := s.checkJWT(auth); err != nil {
			fail(w, 401, err.Error())
			return
		}
		s.app(w, r)
		return
	}
	t, ok := s.tokens[auth]
	if !ok || s.Now().After(t.expires) {
		fail(w, 401, "Bad credentials")
		return
	}
	if t.user != 0 {
		s.userAPI(w, r, t)
		return
	}
	if r.Method != "GET" && s.SecondaryEvery > 0 {
		s.mutations[auth]++
		if s.mutations[auth]%s.SecondaryEvery == 0 {
			w.Header().Set("Retry-After", "2")
			fail(w, 403, "You have exceeded a secondary rate limit")
			return
		}
	}
	w.Header().Set("X-Ratelimit-Remaining", "4990")
	s.repoAPI(w, r, t)
}

func (s *Server) checkJWT(tok string) error {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return fmt.Errorf("A JSON web token could not be decoded")
	}
	enc := base64.RawURLEncoding
	hdr, _ := enc.DecodeString(parts[0])
	var h struct{ Alg string }
	json.Unmarshal(hdr, &h)
	if h.Alg != "RS256" {
		return fmt.Errorf("unsupported algorithm %q", h.Alg)
	}
	sig, _ := enc.DecodeString(parts[2])
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(s.AppKey, crypto.SHA256, d[:], sig) != nil {
		return fmt.Errorf("JWT signature does not verify")
	}
	cl, _ := enc.DecodeString(parts[1])
	var c struct {
		IAT, EXP int64
		ISS      string
	}
	json.Unmarshal(cl, &c)
	now := s.Now().Unix()
	if c.ISS != s.AppID || c.EXP <= now || c.IAT > now+60 || c.EXP-c.IAT > 600+60 {
		return fmt.Errorf("'Expiration time' claim ('exp') is too far in the future or the token is not valid")
	}
	return nil
}

func (s *Server) newToken(prefix string) string {
	b := make([]byte, 18)
	rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) app(w http.ResponseWriter, r *http.Request) {
	var id int64
	if n, _ := fmt.Sscanf(r.URL.Path, "/app/installations/%d/access_tokens", &id); n == 1 && r.Method == "POST" {
		inst, ok := s.Insts[id]
		if !ok {
			fail(w, 404, "Not Found")
			return
		}
		var req struct {
			Repositories []string          `json:"repositories"`
			Permissions  map[string]string `json:"permissions"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		perms := map[string]string{}
		if len(req.Permissions) == 0 {
			for k, v := range inst.Perms {
				perms[k] = v
			}
		}
		for k, v := range req.Permissions {
			g := inst.Perms[k]
			if g == "" || (g == "read" && v == "write") {
				fail(w, 422, "The permissions requested are not granted to this installation.")
				return
			}
			perms[k] = v
		}
		repos := map[string]bool{}
		var listed []map[string]string
		for _, n := range req.Repositories {
			if !inst.Repos[n] {
				fail(w, 422, "There is at least one repository that does not exist or is not accessible to the parent installation.")
				return
			}
			repos[n] = true
			listed = append(listed, map[string]string{"name": n})
		}
		tok := s.newToken("ghs_")
		exp := s.Now().Add(time.Hour)
		s.tokens[tok] = &tokenInfo{inst: id, repos: repos, perms: perms, expires: exp}
		writeJSON(w, 201, map[string]any{"token": tok, "expires_at": exp.UTC().Format(time.RFC3339), "permissions": perms, "repositories": listed})
		return
	}
	if r.Method == "GET" && r.URL.Path == "/app/hook/deliveries" {
		per, cursor := 100, 0
		fmt.Sscan(r.URL.Query().Get("per_page"), &per)
		fmt.Sscan(r.URL.Query().Get("cursor"), &cursor)
		end := min(cursor+per, len(s.Deliveries))
		if end < len(s.Deliveries) {
			w.Header().Set("Link", fmt.Sprintf(`<%s/app/hook/deliveries?per_page=%d&cursor=%d>; rel="next"`, s.TS.URL, per, end))
		}
		page := []map[string]any{}
		if cursor < len(s.Deliveries) {
			page = s.Deliveries[cursor:end]
		}
		writeJSON(w, 200, page)
		return
	}
	if n, _ := fmt.Sscanf(r.URL.Path, "/app/hook/deliveries/%d/attempts", &id); n == 1 && r.Method == "POST" {
		s.Redelivered = append(s.Redelivered, id)
		writeJSON(w, 202, map[string]any{})
		return
	}
	fail(w, 404, "Not Found")
}

func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	uid, ok := s.codes[r.PostForm.Get("code")]
	if !ok || r.PostForm.Get("client_secret") != s.ClientSecret {
		writeJSON(w, 200, map[string]string{"error": "bad_verification_code"})
		return
	}
	delete(s.codes, r.PostForm.Get("code")) // codes are single-use
	tok := s.newToken("ghu_")
	s.tokens[tok] = &tokenInfo{user: uid, expires: s.Now().Add(8 * time.Hour)}
	writeJSON(w, 200, map[string]any{"access_token": tok, "expires_in": 28800, "token_type": "bearer"})
}

// NewCode simulates a user approving sign-in; returns the code GitHub would
// put on the callback URL.
func (s *Server) NewCode(user int64) string {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	c := s.newToken("code_")
	s.codes[c] = user
	return c
}

func (s *Server) userAPI(w http.ResponseWriter, r *http.Request, t *tokenInfo) {
	switch r.URL.Path {
	case "/user":
		writeJSON(w, 200, map[string]any{"id": t.user, "login": s.Users[t.user]})
	case "/user/installations":
		var out []map[string]any
		for _, id := range s.UserInsts[t.user] {
			out = append(out, map[string]any{"id": id, "account": map[string]string{"login": s.Insts[id].Account}})
		}
		writeJSON(w, 200, map[string]any{"total_count": len(out), "installations": out})
	default:
		fail(w, 404, "Not Found")
	}
}

// need returns false (and answers) when the token lacks a permission.
func need(w http.ResponseWriter, t *tokenInfo, perm, level string) bool {
	have := t.perms[perm]
	if have == "write" || have == level {
		return true
	}
	fail(w, 403, "Resource not accessible by integration")
	return false
}

func (s *Server) repoAPI(w http.ResponseWriter, r *http.Request, t *tokenInfo) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/repos/"), "/", 3)
	if len(parts) < 2 {
		fail(w, 404, "Not Found")
		return
	}
	repo, ok := s.Repos[parts[0]+"/"+parts[1]]
	inst := s.Insts[t.inst]
	if !ok || !inst.Repos[parts[1]] || (len(t.repos) > 0 && !t.repos[parts[1]]) {
		fail(w, 404, "Not Found") // GitHub hides repositories a token cannot see
		return
	}
	rest := ""
	if len(parts) == 3 {
		rest = parts[2]
	}
	m := r.Method
	switch {
	case rest == "" && m == "GET":
		writeJSON(w, 200, map[string]any{"name": repo.Name, "full_name": repo.Owner + "/" + repo.Name, "default_branch": repo.DefaultBranch})
	case strings.HasPrefix(rest, "git/ref/heads/") && m == "GET":
		if !need(w, t, "contents", "read") {
			return
		}
		b := strings.TrimPrefix(rest, "git/ref/heads/")
		c, ok := repo.refs[b]
		if !ok {
			fail(w, 404, "Not Found")
			return
		}
		writeJSON(w, 200, map[string]any{"ref": "refs/heads/" + b, "object": map[string]string{"sha": c, "type": "commit"}})
	case strings.HasPrefix(rest, "git/commits/") && m == "GET":
		if !need(w, t, "contents", "read") {
			return
		}
		c, ok := repo.commits[strings.TrimPrefix(rest, "git/commits/")]
		if !ok {
			fail(w, 404, "Not Found")
			return
		}
		var ps []map[string]string
		for _, p := range c.Parents {
			ps = append(ps, map[string]string{"sha": p})
		}
		writeJSON(w, 200, map[string]any{"tree": map[string]string{"sha": c.Tree}, "parents": ps, "message": c.Message})
	case strings.HasPrefix(rest, "git/trees/") && m == "GET":
		if !need(w, t, "contents", "read") {
			return
		}
		es, ok := repo.trees[strings.TrimPrefix(rest, "git/trees/")]
		if !ok {
			fail(w, 404, "Not Found")
			return
		}
		writeJSON(w, 200, map[string]any{"tree": es})
	case strings.HasPrefix(rest, "contents/") && m == "GET":
		if !need(w, t, "contents", "read") {
			return
		}
		ref := r.URL.Query().Get("ref")
		if ref == "" {
			ref = repo.refs[repo.DefaultBranch]
		}
		files := repo.Flatten(ref)
		c, ok := files[strings.TrimPrefix(rest, "contents/")]
		if !ok {
			fail(w, 404, "Not Found")
			return
		}
		writeJSON(w, 200, map[string]string{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(c))})
	case rest == "git/blobs" && m == "POST":
		if !need(w, t, "contents", "write") {
			return
		}
		var req struct{ Content, Encoding string }
		json.NewDecoder(r.Body).Decode(&req)
		b, err := base64.StdEncoding.DecodeString(req.Content)
		if err != nil || req.Encoding != "base64" {
			fail(w, 422, "bad blob")
			return
		}
		id := sha("blob", b)
		repo.blobs[id] = b
		writeJSON(w, 201, map[string]string{"sha": id})
	case rest == "git/trees" && m == "POST":
		if !need(w, t, "contents", "write") {
			return
		}
		var req struct {
			BaseTree string      `json:"base_tree"`
			Tree     []treeEntry `json:"tree"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		flat := map[string]treeEntry{}
		var walk func(tree, prefix string)
		walk = func(tree, prefix string) {
			for _, e := range repo.trees[tree] {
				if e.Type == "tree" {
					walk(e.SHA, prefix+e.Path+"/")
				} else {
					e.Path = prefix + e.Path
					flat[e.Path] = e
				}
			}
		}
		walk(req.BaseTree, "")
		for _, e := range req.Tree {
			if strings.HasPrefix(e.Path, ".github/workflows/") && t.perms["workflows"] != "write" {
				fail(w, 403, "refusing to allow a GitHub App to create or update workflow without `workflows` permission")
				return
			}
			if _, ok := repo.blobs[e.SHA]; !ok {
				fail(w, 422, "unknown blob")
				return
			}
			flat[e.Path] = e
		}
		writeJSON(w, 201, map[string]string{"sha": repo.buildTree(flat)})
	case rest == "git/commits" && m == "POST":
		if !need(w, t, "contents", "write") {
			return
		}
		var req struct {
			Message string   `json:"message"`
			Tree    string   `json:"tree"`
			Parents []string `json:"parents"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		writeJSON(w, 201, map[string]string{"sha": repo.addCommit(commit{Tree: req.Tree, Parents: req.Parents, Message: req.Message})})
	case rest == "git/refs" && m == "POST":
		if !need(w, t, "contents", "write") {
			return
		}
		var req struct{ Ref, SHA string }
		json.NewDecoder(r.Body).Decode(&req)
		b := strings.TrimPrefix(req.Ref, "refs/heads/")
		if b == repo.DefaultBranch {
			fail(w, 422, "protected branch")
			return
		}
		if _, ok := repo.refs[b]; ok {
			fail(w, 422, "Reference already exists")
			return
		}
		repo.refs[b] = req.SHA
		writeJSON(w, 201, map[string]string{"ref": req.Ref})
	case strings.HasPrefix(rest, "git/refs/heads/") && m == "PATCH":
		if !need(w, t, "contents", "write") {
			return
		}
		b := strings.TrimPrefix(rest, "git/refs/heads/")
		if b == repo.DefaultBranch {
			fail(w, 422, "protected branch")
			return
		}
		var req struct {
			SHA   string `json:"sha"`
			Force bool   `json:"force"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		repo.refs[b] = req.SHA
		writeJSON(w, 200, map[string]string{"ref": "refs/heads/" + b})
	case strings.HasPrefix(rest, "issues/") && strings.HasSuffix(rest, "/comments") && m == "POST":
		// Comments on a pull request need pull_requests (or issues) write.
		if t.perms["pull_requests"] != "write" && !need(w, t, "issues", "write") {
			return
		}
		n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rest, "issues/"), "/comments"))
		if n < 1 || n > len(repo.PRs) {
			fail(w, 404, "Not Found")
			return
		}
		var req struct{ Body string }
		json.NewDecoder(r.Body).Decode(&req)
		repo.Comments = append(repo.Comments, Comment{Number: n, Body: req.Body})
		writeJSON(w, 201, map[string]any{"id": len(repo.Comments), "body": req.Body})
	case strings.HasPrefix(rest, "issues/") && strings.HasSuffix(rest, "/labels") && m == "POST":
		if t.perms["pull_requests"] != "write" && !need(w, t, "issues", "write") {
			return
		}
		n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rest, "issues/"), "/labels"))
		if n < 1 || n > len(repo.PRs) {
			fail(w, 404, "Not Found")
			return
		}
		var req struct{ Labels []string }
		json.NewDecoder(r.Body).Decode(&req)
		for _, l := range req.Labels {
			if !slices.Contains(repo.PRs[n-1].Labels, l) {
				repo.PRs[n-1].Labels = append(repo.PRs[n-1].Labels, l)
			}
		}
		writeJSON(w, 200, repo.PRs[n-1].Labels)
	case rest == "pulls" && m == "GET":
		if !need(w, t, "pull_requests", "read") {
			return
		}
		head := r.URL.Query().Get("head")
		var out []map[string]any
		for _, pr := range repo.PRs {
			if repo.Owner+":"+pr.Head == head && pr.State == "open" {
				out = append(out, map[string]any{"number": pr.Number})
			}
		}
		writeJSON(w, 200, out)
	case rest == "pulls" && m == "POST":
		if !need(w, t, "pull_requests", "write") {
			return
		}
		var req struct{ Title, Head, Base, Body string }
		json.NewDecoder(r.Body).Decode(&req)
		pr := &PR{Number: len(repo.PRs) + 1, Head: req.Head, Base: req.Base, Title: req.Title, Body: req.Body, State: "open"}
		repo.PRs = append(repo.PRs, pr)
		writeJSON(w, 201, map[string]any{"number": pr.Number})
	case strings.HasPrefix(rest, "pulls/") && m == "PATCH":
		if !need(w, t, "pull_requests", "write") {
			return
		}
		n, _ := strconv.Atoi(strings.TrimPrefix(rest, "pulls/"))
		if n < 1 || n > len(repo.PRs) {
			fail(w, 404, "Not Found")
			return
		}
		var req struct{ Title, Body string }
		json.NewDecoder(r.Body).Decode(&req)
		repo.PRs[n-1].Title, repo.PRs[n-1].Body = req.Title, req.Body
		writeJSON(w, 200, map[string]any{"number": n})
	case rest == "keys" && m == "GET":
		if !need(w, t, "administration", "read") {
			return
		}
		writeJSON(w, 200, repo.DeployKeys)
	case rest == "keys" && m == "POST":
		if !need(w, t, "administration", "write") {
			return
		}
		var req struct {
			Title, Key string
			ReadOnly   bool `json:"read_only"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		for _, k := range repo.DeployKeys {
			if strings.Join(strings.Fields(k.Key)[:2], " ") == strings.Join(strings.Fields(req.Key)[:min(2, len(strings.Fields(req.Key)))], " ") {
				fail(w, 422, "key is already in use")
				return
			}
		}
		s.nextID++
		k := DeployKey{ID: s.nextID, Key: req.Key, Title: req.Title, ReadOnly: req.ReadOnly, CreatedAt: s.Now().UTC().Format(time.RFC3339)}
		repo.DeployKeys = append(repo.DeployKeys, k)
		writeJSON(w, 201, k)
	case strings.HasPrefix(rest, "keys/") && m == "DELETE":
		if !need(w, t, "administration", "write") {
			return
		}
		id, _ := strconv.ParseInt(strings.TrimPrefix(rest, "keys/"), 10, 64)
		for i, k := range repo.DeployKeys {
			if k.ID == id {
				repo.DeployKeys = append(repo.DeployKeys[:i], repo.DeployKeys[i+1:]...)
				w.WriteHeader(204)
				return
			}
		}
		fail(w, 404, "Not Found")
	case rest == "check-runs" && m == "POST":
		if !need(w, t, "checks", "write") {
			return
		}
		var req struct {
			Name, Conclusion string
			HeadSHA          string `json:"head_sha"`
			Output           struct{ Title string }
		}
		json.NewDecoder(r.Body).Decode(&req)
		s.nextID++
		repo.Checks = append(repo.Checks, CheckRun{ID: s.nextID, HeadSHA: req.HeadSHA, Name: req.Name, Conclusion: req.Conclusion, Title: req.Output.Title})
		writeJSON(w, 201, map[string]any{"id": s.nextID})
	case strings.HasPrefix(rest, "tarball/") && m == "GET":
		if !need(w, t, "contents", "read") {
			return
		}
		ref := strings.TrimPrefix(rest, "tarball/")
		if c, ok := repo.refs[ref]; ok {
			ref = c
		}
		if _, ok := repo.commits[ref]; !ok {
			fail(w, 404, "Not Found")
			return
		}
		// codeload URLs carry their own short-lived credential.
		// codeload is another host; "localhost" here, so the client's
		// redirect handling sees a different host from 127.0.0.1.
		w.Header().Set("Location", strings.Replace(s.TS.URL, "127.0.0.1", "localhost", 1)+"/_codeload/"+repo.Owner+"/"+repo.Name+"/"+ref)
		w.WriteHeader(http.StatusFound)
	default:
		fail(w, 404, "Not Found")
	}
}

func (s *Server) codeload(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		// The real codeload host would not receive it; the fake records it.
		s.Requests = append(s.Requests, "AUTH-FORWARDED")
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/_codeload/"), "/")
	if len(parts) != 3 {
		http.NotFound(w, r)
		return
	}
	repo := s.Repos[parts[0]+"/"+parts[1]]
	files := repo.Flatten(parts[2])
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	prefix := fmt.Sprintf("%s-%s-%s/", parts[0], parts[1], parts[2][:7])
	tw.WriteHeader(&tar.Header{Name: prefix, Typeflag: tar.TypeDir, Mode: 0o755})
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		mode := int64(0o644)
		if repo.ModeOf(parts[2], n) == "100755" {
			mode = 0o755
		}
		tw.WriteHeader(&tar.Header{Name: prefix + n, Mode: mode, Size: int64(len(files[n])), Typeflag: tar.TypeReg})
		tw.Write([]byte(files[n]))
	}
	tw.Close()
	gz.Close()
	w.Header().Set("Content-Type", "application/x-gzip")
	w.Write(buf.Bytes())
}
