// Package fakegl is an in-memory GitLab for tests: the subset of REST API
// v4 the connector uses, with GitLab's commit semantics (start_sha, force)
// and authentication by PRIVATE-TOKEN or bearer token.
package fakegl

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
)

type Commit struct {
	ID      string
	Parents []string
	Files   map[string]string
}

type MR struct {
	IID                int
	Source, Target     string
	Title, Description string
	State              string
}

type Status struct {
	SHA, Name, State, Description string
}

type Project struct {
	ID            int64
	Path          string
	DefaultBranch string
	CIConfigPath  string
	Branches      map[string]string // name -> commit id
	Commits       map[string]*Commit
	MRs           []*MR
	Statuses      []Status
	Hooks         []*Hook
	Archived      bool
}

// Hook is a project webhook the connector registered.
type Hook struct {
	ID         int64
	URL, Token string
	Push, MR   bool
	VerifyTLS  bool
}

type Server struct {
	TS        *httptest.Server
	Token     string // accepted as PRIVATE-TOKEN or bearer
	mu        sync.Mutex
	Projects  map[string]*Project
	Mutations []string
	Throttle  int // answer this many requests with 429 first
	n         int
	// TokenExpires is what /personal_access_tokens/self reports ("" for
	// none); TokenRevoked makes it report a revoked token.
	TokenExpires string
	TokenRevoked bool
	nextHook     int64
}

func New(token string) *Server {
	s := &Server{Token: token, Projects: map[string]*Project{}}
	s.TS = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// NewTLS is New served over TLS (the product requires https instances);
// use TS.Client() to reach it.
func NewTLS(token string) *Server {
	s := &Server{Token: token, Projects: map[string]*Project{}}
	s.TS = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	return s
}

func (s *Server) Close() { s.TS.Close() }

// URL is the API base for the client.
func (s *Server) URL() string { return s.TS.URL + "/api/v4" }

func id(parents []string, files map[string]string) string {
	h := sha1.New()
	fmt.Fprint(h, parents)
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(h, "%s\x00%s\x00", k, files[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// AddProject creates a project whose default branch holds files.
func (s *Server) AddProject(path string, files map[string]string) *Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &Commit{Files: files}
	c.ID = id(nil, files)
	p := &Project{ID: int64(1000 + len(s.Projects)), Path: path, DefaultBranch: "main", Branches: map[string]string{"main": c.ID}, Commits: map[string]*Commit{c.ID: c}}
	s.Projects[path] = p
	return p
}

// WebURL is a project's page.
func (s *Server) WebURL(p *Project) string { return s.TS.URL + "/" + p.Path }

func (s *Server) project(key string) *Project {
	if p := s.Projects[key]; p != nil {
		return p
	}
	for _, p := range s.Projects {
		if fmt.Sprint(p.ID) == key {
			return p
		}
	}
	return nil
}

func (s *Server) projectJSON(p *Project) map[string]any {
	return map[string]any{"id": p.ID, "path_with_namespace": p.Path, "default_branch": p.DefaultBranch,
		"ci_config_path": p.CIConfigPath, "web_url": s.WebURL(p), "archived": p.Archived, "empty_repo": len(p.Commits) == 0}
}

// Push adds a commit to a branch as a person would.
func (s *Server) Push(path, branch string, files map[string]string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.Projects[path]
	parent := p.Commits[p.Branches[branch]]
	nf := map[string]string{}
	for k, v := range parent.Files {
		nf[k] = v
	}
	for k, v := range files {
		nf[k] = v
	}
	c := &Commit{Parents: []string{parent.ID}, Files: nf}
	c.ID = id(c.Parents, nf)
	p.Commits[c.ID] = c
	p.Branches[branch] = c.ID
	return c.ID
}

func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Header.Get("PRIVATE-TOKEN") != s.Token && r.Header.Get("Authorization") != "Bearer "+s.Token {
		write(w, 401, map[string]string{"message": "401 Unauthorized"})
		return
	}
	if s.n < s.Throttle {
		s.n++
		w.Header().Set("Retry-After", "2")
		write(w, 429, map[string]string{"message": "Retry later"})
		return
	}
	if r.URL.Path == "/api/v4/personal_access_tokens/self" {
		write(w, 200, map[string]any{"expires_at": s.TokenExpires, "revoked": s.TokenRevoked, "active": !s.TokenRevoked, "scopes": []string{"api"}})
		return
	}
	if g, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v4/groups/"); ok {
		enc, rest, _ := strings.Cut(g, "/")
		gp, _ := url.PathUnescape(enc)
		var in []*Project
		for _, p := range s.Projects {
			if strings.HasPrefix(p.Path, gp+"/") {
				in = append(in, p)
			}
		}
		if len(in) == 0 {
			write(w, 404, map[string]string{"message": "404 Group Not Found"})
			return
		}
		switch rest {
		case "":
			write(w, 200, map[string]any{"id": 77, "full_path": gp})
		case "projects":
			sort.Slice(in, func(i, j int) bool { return in[i].ID < in[j].ID })
			out := []map[string]any{}
			page, per := 1, 100
			fmt.Sscan(r.URL.Query().Get("page"), &page)
			fmt.Sscan(r.URL.Query().Get("per_page"), &per)
			for i, p := range in {
				if i >= (page-1)*per && i < page*per && !(p.Archived && r.URL.Query().Get("archived") == "false") {
					out = append(out, s.projectJSON(p))
				}
			}
			write(w, 200, out)
		default:
			write(w, 404, map[string]string{"message": "404 Not Found"})
		}
		return
	}
	ep := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v4/projects/")
	enc, rest, _ := strings.Cut(ep, "/")
	pp, _ := url.PathUnescape(enc)
	p := s.project(pp)
	if p == nil {
		write(w, 404, map[string]string{"message": "404 Project Not Found"})
		return
	}
	if r.Method != http.MethodGet {
		s.Mutations = append(s.Mutations, r.Method+" "+rest)
	}
	q := r.URL.Query()
	switch {
	case r.Method == "GET" && rest == "":
		write(w, 200, s.projectJSON(p))
	case r.Method == "GET" && rest == "hooks":
		out := []map[string]any{}
		for _, h := range p.Hooks {
			out = append(out, map[string]any{"id": h.ID, "url": h.URL, "push_events": h.Push, "merge_requests_events": h.MR})
		}
		write(w, 200, out)
	case (r.Method == "POST" && rest == "hooks") || (r.Method == "PUT" && strings.HasPrefix(rest, "hooks/")):
		var in struct {
			URL       string `json:"url"`
			Token     string `json:"token"`
			Push      bool   `json:"push_events"`
			MR        bool   `json:"merge_requests_events"`
			VerifyTLS bool   `json:"enable_ssl_verification"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		h := &Hook{}
		if r.Method == "PUT" {
			h = nil
			for _, x := range p.Hooks {
				if fmt.Sprint(x.ID) == strings.TrimPrefix(rest, "hooks/") {
					h = x
				}
			}
			if h == nil {
				write(w, 404, map[string]string{"message": "404 Not found"})
				return
			}
		} else {
			s.nextHook++
			h.ID = s.nextHook
			p.Hooks = append(p.Hooks, h)
		}
		h.URL, h.Token, h.Push, h.MR, h.VerifyTLS = in.URL, in.Token, in.Push, in.MR, in.VerifyTLS
		write(w, 201, map[string]any{"id": h.ID, "url": h.URL})
	case r.Method == "GET" && strings.HasPrefix(rest, "repository/branches/"):
		name, _ := url.PathUnescape(strings.TrimPrefix(rest, "repository/branches/"))
		sha, ok := p.Branches[name]
		if !ok {
			write(w, 404, map[string]string{"message": "404 Branch Not Found"})
			return
		}
		write(w, 200, map[string]any{"name": name, "commit": map[string]string{"id": sha}})
	case r.Method == "GET" && strings.HasPrefix(rest, "repository/files/"):
		fp, _ := url.PathUnescape(strings.TrimPrefix(rest, "repository/files/"))
		ref := q.Get("ref")
		if b, ok := p.Branches[ref]; ok {
			ref = b
		}
		c := p.Commits[ref]
		if c == nil {
			write(w, 404, map[string]string{"message": "404 Commit Not Found"})
			return
		}
		content, ok := c.Files[fp]
		if !ok {
			write(w, 404, map[string]string{"message": "404 File Not Found"})
			return
		}
		write(w, 200, map[string]any{"file_path": fp, "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(content))})
	case r.Method == "GET" && strings.HasPrefix(rest, "repository/commits/"):
		c := p.Commits[strings.TrimPrefix(rest, "repository/commits/")]
		if c == nil {
			write(w, 404, map[string]string{"message": "404 Commit Not Found"})
			return
		}
		write(w, 200, map[string]any{"id": c.ID, "parent_ids": c.Parents})
	case r.Method == "POST" && rest == "repository/commits":
		var in struct {
			Branch   string `json:"branch"`
			StartSHA string `json:"start_sha"`
			Force    bool   `json:"force"`
			Actions  []struct {
				Action, FilePath, Content, Encoding string
			} `json:"actions"`
		}
		var raw struct {
			Branch   string           `json:"branch"`
			StartSHA string           `json:"start_sha"`
			Force    bool             `json:"force"`
			Actions  []map[string]any `json:"actions"`
		}
		json.NewDecoder(r.Body).Decode(&raw)
		in.Branch, in.StartSHA, in.Force = raw.Branch, raw.StartSHA, raw.Force
		parent := ""
		head, exists := p.Branches[in.Branch]
		switch {
		case exists && in.Force && in.StartSHA != "":
			parent = in.StartSHA
		case exists:
			parent = head
		case in.StartSHA != "":
			parent = in.StartSHA
		default:
			write(w, 400, map[string]string{"message": "You can only create or edit files when you are on a branch"})
			return
		}
		base := p.Commits[parent]
		if base == nil {
			write(w, 400, map[string]string{"message": "invalid start_sha"})
			return
		}
		nf := map[string]string{}
		for k, v := range base.Files {
			nf[k] = v
		}
		for _, a := range raw.Actions {
			fp, _ := a["file_path"].(string)
			content, _ := a["content"].(string)
			if a["encoding"] == "base64" {
				b, _ := base64.StdEncoding.DecodeString(content)
				content = string(b)
			}
			if _, ok := nf[fp]; !ok && a["action"] == "update" {
				write(w, 400, map[string]string{"message": "A file with this name doesn't exist"})
				return
			}
			nf[fp] = content
		}
		c := &Commit{Parents: []string{parent}, Files: nf}
		c.ID = id(c.Parents, nf)
		p.Commits[c.ID] = c
		p.Branches[in.Branch] = c.ID
		write(w, 201, map[string]any{"id": c.ID, "parent_ids": c.Parents})
	case r.Method == "GET" && rest == "merge_requests":
		out := []map[string]any{}
		for _, m := range p.MRs {
			if m.State == q.Get("state") && m.Source == q.Get("source_branch") {
				out = append(out, map[string]any{"iid": m.IID})
			}
		}
		write(w, 200, out)
	case r.Method == "POST" && rest == "merge_requests":
		var in struct {
			Source      string `json:"source_branch"`
			Target      string `json:"target_branch"`
			Title       string `json:"title"`
			Description string `json:"description"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		m := &MR{IID: len(p.MRs) + 1, Source: in.Source, Target: in.Target, Title: in.Title, Description: in.Description, State: "opened"}
		p.MRs = append(p.MRs, m)
		write(w, 201, map[string]any{"iid": m.IID})
	case r.Method == "POST" && strings.HasPrefix(rest, "statuses/"):
		var in struct {
			State, Name, Description string
		}
		json.NewDecoder(r.Body).Decode(&in)
		switch in.State {
		case "pending", "running", "success", "failed", "canceled", "skipped":
		default:
			write(w, 400, map[string]string{"message": "state is invalid"})
			return
		}
		p.Statuses = append(p.Statuses, Status{SHA: strings.TrimPrefix(rest, "statuses/"), Name: in.Name, State: in.State, Description: in.Description})
		write(w, 201, map[string]any{"status": in.State})
	case r.Method == "GET" && rest == "repository/archive.tar.gz":
		c := p.Commits[q.Get("sha")]
		if c == nil {
			write(w, 404, map[string]string{"message": "404 Commit Not Found"})
			return
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		prefix := strings.ReplaceAll(p.Path, "/", "-") + "-" + c.ID + "-" + c.ID + "/"
		tw.WriteHeader(&tar.Header{Name: prefix, Typeflag: tar.TypeDir, Mode: 0o755})
		keys := make([]string, 0, len(c.Files))
		for k := range c.Files {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			tw.WriteHeader(&tar.Header{Name: prefix + k, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(c.Files[k]))})
			tw.Write([]byte(c.Files[k]))
		}
		tw.Close()
		gz.Close()
		w.Header().Set("Content-Type", "application/gzip")
		w.Write(buf.Bytes())
	default:
		write(w, 404, map[string]string{"message": "404 Not Found: " + r.Method + " " + rest})
	}
}
