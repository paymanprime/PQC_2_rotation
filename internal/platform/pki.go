package platform

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/pki"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// The internal PKI (S4.1) and the new-root playbook (S4.2) in the
// platform. The scan job collects each repository's graph; the PKI page
// merges them; a move is a pki.Plan whose steps produce pull requests and
// whose gates are cleared by re-scans and by acceptance records. Nothing is
// changed directly: every change is a pull request the customer merges,
// and every step, observation and acceptance is a record in the evidence
// chain.

// PKIView is a tenant's PKI across repositories. IDs are prefixed with the
// repository ("acme/infra#pem:certs/root.pem"), since two repositories can
// use the same path.
type PKIView struct {
	Graph     pki.Graph
	Repos     []store.PKIGraph
	ByRepo    map[string]pki.Graph // unprefixed, by repository
	RepoIDs   map[string]int64
	Readiness map[string]store.Readiness
	Decision  pki.Decision
}

// RepoOf splits a prefixed ID.
func RepoOf(id string) (repo, local string) {
	repo, local, _ = strings.Cut(id, "#")
	return repo, local
}

// PKIView merges the stored graphs and applies the readiness records:
// a workload that passed an acceptance test against an ML-DSA test
// hierarchy is "yes", one that failed is "no".
func (p *Platform) PKIView(ctx context.Context, tenant string) (PKIView, error) {
	v := PKIView{ByRepo: map[string]pki.Graph{}, RepoIDs: map[string]int64{}}
	var err error
	if v.Repos, err = p.DB.PKIGraphs(ctx, tenant); err != nil {
		return v, err
	}
	if v.Readiness, err = p.DB.Readiness(ctx, tenant); err != nil {
		return v, err
	}
	seen := map[string]bool{}
	for _, rg := range v.Repos {
		var g pki.Graph
		if err := json.Unmarshal(rg.Graph, &g); err != nil {
			continue
		}
		v.ByRepo[rg.Repo], v.RepoIDs[rg.Repo] = g, rg.RepoID
		px := rg.Repo + "#"
		for _, x := range g.Issuers {
			x.ID, x.File = px+x.ID, px+x.File
			v.Graph.Issuers = append(v.Graph.Issuers, x)
		}
		for _, x := range g.Anchors {
			if !seen[x.SHA256] {
				seen[x.SHA256] = true
				x.File = px + x.File
				v.Graph.Anchors = append(v.Graph.Anchors, x)
			}
		}
		for _, x := range g.Channels {
			x.ID, x.File = px+x.ID, px+x.File
			v.Graph.Channels = append(v.Graph.Channels, x)
		}
		for _, x := range g.Workloads {
			x.ID, x.File = px+x.ID, px+x.File
			if r, ok := v.Readiness[x.ID]; ok {
				x.MLDSA = "no"
				if r.OK {
					x.MLDSA = "yes"
				}
				x.Basis = fmt.Sprintf("acceptance test against an ML-DSA hierarchy (%s), recorded by %s on %s", r.Through, r.SetBy, r.SetAt.UTC().Format("2 Jan 2006"))
				if r.Detail != "" {
					x.Basis += ": " + r.Detail
				}
			}
			v.Graph.Workloads = append(v.Graph.Workloads, x)
		}
	}
	v.Decision = pki.Choose(v.Graph)
	return v, nil
}

// carries reports whether a channel, as last scanned, carries an anchor:
// directly, or for an image through the PEM file it copies in.
func (v PKIView) carries(id, sha string) (yes, visible bool) {
	repo, local := RepoOf(id)
	g := v.ByRepo[repo]
	for _, c := range g.Channels {
		if c.ID != local {
			continue
		}
		if c.Kind == "image" {
			for _, src := range c.Sources {
				for _, cand := range imageSources(c.File, src) {
					for _, pc := range g.Channels {
						if pc.Kind == "pem-bundle" && pc.File == cand {
							return contains(pc.Anchors, sha), true
						}
					}
				}
			}
			return false, false
		}
		// trust-manager reads most sources from the cluster; only inline
		// anchors are visible in the repository.
		return contains(c.Anchors, sha), c.Kind != "trust-manager" || contains(c.Sources, "inLine")
	}
	return false, false
}

// imageSources are the repository paths a Dockerfile COPY source may name:
// relative to the Dockerfile's directory (the usual build context) or to
// the repository's root.
func imageSources(dockerfile, src string) []string {
	// COPY sources are relative to the build context, a leading slash too.
	src = strings.TrimLeft(strings.TrimPrefix(src, "./"), "/")
	var out []string
	for _, p := range []string{path.Clean(path.Join(path.Dir(dockerfile), src)), path.Clean(src)} {
		// A source outside the repository, or a pattern, is not a file to read.
		if p != "." && !strings.HasPrefix(p, "..") && !strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "*?[") && !contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// pkiMove is the stored plan with its playbook state.
type pkiMove struct {
	row  store.PKIPlan
	plan *pki.Plan
}

func (p *Platform) loadMove(ctx context.Context, tenant, id string) (pkiMove, error) {
	row, err := p.DB.PKIPlanByID(ctx, tenant, id)
	if err != nil {
		return pkiMove{}, err
	}
	var pl pki.Plan
	if err := json.Unmarshal(row.Plan, &pl); err != nil {
		return pkiMove{}, err
	}
	if pl.Distributed == nil {
		pl.Distributed = map[string]time.Time{}
	}
	if pl.Accepted == nil {
		pl.Accepted = map[string]pki.Acceptance{}
	}
	return pkiMove{row, &pl}, nil
}

// changeMove applies fn to a plan and stores it with its evidence records,
// trying again if another writer changed the plan meanwhile.
func (p *Platform) changeMove(ctx context.Context, tenant, id string, fn func(m *pkiMove) ([]store.ChainAppend, error)) error {
	for attempt := 0; ; attempt++ {
		m, err := p.loadMove(ctx, tenant, id)
		if err != nil {
			return err
		}
		read := m.row.UpdatedAt
		ev, err := fn(&m)
		if err != nil {
			return err
		}
		if ev == nil {
			return nil // nothing changed
		}
		m.row.Step = int(m.plan.Step)
		m.row.Plan, _ = json.Marshal(m.plan)
		err = p.DB.UpdatePKIPlan(ctx, tenant, m.row, read, p.now(), ev...)
		if errors.Is(err, store.ErrConflict) && attempt < 4 {
			continue
		}
		return err
	}
}

func stepRecord(plan, what string, body map[string]any) store.ChainAppend {
	body["plan"] = plan
	body["what"] = what
	return store.ChainAppend{Kind: "playbook.step", Ref: "pki/" + plan + "/" + what, Body: body}
}

// advance moves a plan on if its gate is clear, and records it.
func advance(m *pkiMove, now time.Time, by string) (store.ChainAppend, error) {
	from := m.plan.Step
	if err := m.plan.Advance(now); err != nil {
		return store.ChainAppend{}, err
	}
	return stepRecord(m.row.ID, "advance/"+from.String(), map[string]any{"from": from.String(), "to": m.plan.Step.String(), "by": by,
		"at": now.UTC(), "retire_after": retireAfter(m.plan)}), nil
}

func retireAfter(p *pki.Plan) *time.Time {
	if p.SwitchedAt.IsZero() {
		return nil
	}
	t := p.RetireAfter().UTC()
	return &t
}

// StartMove opens a plan to move the relying parties of one anchor to a
// new hierarchy. The channels are those that carry the anchor (or may, for
// trust-manager Bundles fed from the cluster); the workloads are the
// relying parties in the repositories that hold those channels. L is the
// longest lifetime the old hierarchy issues; when no issuer in the graph
// says, the person must.
func (p *Platform) StartMove(ctx context.Context, tenant, old string, maxLife, span, skew time.Duration, by string) (string, error) {
	v, err := p.PKIView(ctx, tenant)
	if err != nil {
		return "", err
	}
	known := false
	for _, a := range v.Graph.Anchors {
		known = known || a.SHA256 == old
	}
	if !known {
		return "", fmt.Errorf("no anchor %s in the scanned repositories", old)
	}
	var chans, wls []string
	repos := map[string]bool{}
	for _, c := range v.Graph.Channels {
		yes, visible := v.carries(c.ID, old)
		// A channel whose anchors the repository does not show (a Bundle fed
		// from the cluster, an image copying a file not in the repository)
		// is in the plan too: a person says what it carries.
		if yes || (c.Kind == "trust-manager" && (!visible || len(c.Sources) > 0)) || (c.Kind == "image" && !visible) {
			chans = append(chans, c.ID)
			r, _ := RepoOf(c.ID)
			repos[r] = true
		}
	}
	if len(chans) == 0 {
		return "", errors.New("no channel in the scanned repositories carries this anchor")
	}
	for _, w := range v.Graph.Workloads {
		if r, _ := RepoOf(w.ID); repos[r] {
			wls = append(wls, w.ID)
		}
	}
	if len(wls) == 0 {
		for _, w := range v.Graph.Workloads {
			wls = append(wls, w.ID)
		}
	}
	if maxLife <= 0 {
		for _, is := range v.Graph.Issuers {
			if is.MaxLife > maxLife {
				maxLife = is.MaxLife
			}
		}
	}
	if maxLife <= 0 {
		return "", errors.New("no issuer in the repositories says how long its certificates live: enter L, the longest lifetime the old hierarchy issues")
	}
	if span <= 0 {
		span = 7 * 24 * time.Hour
	}
	if skew <= 0 {
		skew = 5 * time.Minute
	}
	plan := pki.NewPlan(old, v.Decision, chans, wls, maxLife, span, skew)
	b, _ := json.Marshal(plan)
	now := p.now()
	return p.DB.NewPKIPlan(ctx, tenant, b, by, now, func(id string) (string, string, any) {
		return "playbook.step", "pki/" + id + "/start", map[string]any{"plan": id, "what": "start", "by": by, "old": old,
			"decision": v.Decision, "channels": chans, "workloads": wls, "max_life": maxLife.String(), "switch_span": span.String(), "skew": skew.String()}
	})
}

// RecordNewCA is step 1's evidence: the new CA's certificate, created by
// the customer with the algorithm the decision names (or stronger).
func (p *Platform) RecordNewCA(ctx context.Context, tenant, id, pemText, by string) error {
	blk, rest := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if blk == nil || blk.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) > 0 {
		return errors.New("paste one PEM certificate: the new CA's")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return fmt.Errorf("not a certificate: %v", err)
	}
	if !c.IsCA || !c.BasicConstraintsValid {
		return errors.New("that certificate is not a CA (basic constraints)")
	}
	alg := pki.CertKeyAlg(c)
	now := p.now()
	if now.After(c.NotAfter) || now.Before(c.NotBefore) {
		return errors.New("that certificate is not valid now")
	}
	fp := sha256.Sum256(c.Raw)
	clean := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	return p.changeMove(ctx, tenant, id, func(m *pkiMove) ([]store.ChainAppend, error) {
		if m.plan.Step != pki.Create {
			return nil, fmt.Errorf("the plan is in step %d (%s)", m.plan.Step, m.plan.Step)
		}
		if !strongEnough(alg, m.plan.Decision.Alg) {
			return nil, fmt.Errorf("the new CA's key is %s; the plan calls for %s or stronger", alg, m.plan.Decision.Alg)
		}
		if hex.EncodeToString(fp[:]) == m.plan.Old {
			return nil, errors.New("that is the old anchor")
		}
		m.plan.New, m.row.NewPEM = hex.EncodeToString(fp[:]), clean
		rec := stepRecord(m.row.ID, "create", map[string]any{"by": by, "new": m.plan.New, "subject": c.Subject.String(), "key_alg": alg,
			"signature_alg": pki.CertSigAlg(c), "not_after": c.NotAfter.UTC(), "certificate": clean})
		adv, err := advance(m, now, by)
		if err != nil {
			return nil, err
		}
		return []store.ChainAppend{rec, adv}, nil
	})
}

// strongEnough: an ML-DSA decision needs ML-DSA; a P-384 interim accepts
// P-384, P-521 or ML-DSA.
func strongEnough(have, want string) bool {
	switch {
	case pki.QuantumSafe(want):
		return pki.QuantumSafe(have)
	case want == "P-384":
		return have == "P-384" || have == "P-521" || pki.QuantumSafe(have)
	}
	return have == want
}

// RecordAcceptance is step 3's evidence: one relying party's result against
// a certificate from the new hierarchy.
func (p *Platform) RecordAcceptance(ctx context.Context, tenant, id, workload, through string, ok bool, detail, by string) error {
	if through != "running-process" && through != "fresh-process" && through != "lab" {
		return fmt.Errorf("through %q: running-process, fresh-process or lab", through)
	}
	if len(detail) > 500 {
		detail = detail[:500]
	}
	now := p.now()
	return p.changeMove(ctx, tenant, id, func(m *pkiMove) ([]store.ChainAppend, error) {
		if m.plan.Step != pki.Distribute && m.plan.Step != pki.Prove {
			return nil, fmt.Errorf("acceptance is recorded in steps 2 and 3; the plan is in step %d (%s)", m.plan.Step, m.plan.Step)
		}
		if !contains(m.plan.Workloads, workload) {
			return nil, fmt.Errorf("%s is not a relying party of this plan", workload)
		}
		a := pki.Acceptance{At: now.UTC(), Through: through, OK: ok, Detail: detail}
		m.plan.Accepted[workload] = a
		ab, _ := json.Marshal(a)
		// The ref names the result itself: a second, different result at
		// the same moment is a record of its own; the same one again is not.
		return []store.ChainAppend{stepRecord(m.row.ID, "accept/"+workload+"/"+sha256hex(string(ab))[:16],
			map[string]any{"by": by, "workload": workload, "acceptance": a, "new": m.plan.New})}, nil
	})
}

// AttestChannel records, for a channel the repositories cannot show, what
// a person checked: that it carries both anchors, or that it is not part
// of this move. Either clears the channel in step 2's gate.
func (p *Platform) AttestChannel(ctx context.Context, tenant, id, ch, what, by string) error {
	if what != "both" && what != "unrelated" {
		return errors.New("say whether the channel carries both anchors or is not part of this move")
	}
	now := p.now()
	return p.changeMove(ctx, tenant, id, func(m *pkiMove) ([]store.ChainAppend, error) {
		if m.plan.Step != pki.Distribute {
			return nil, fmt.Errorf("channels are checked in step 2; the plan is in step %d (%s)", m.plan.Step, m.plan.Step)
		}
		if !contains(m.plan.Channels, ch) {
			return nil, fmt.Errorf("%s is not a channel of this plan", ch)
		}
		if _, done := m.plan.Distributed[ch]; done {
			return nil, nil
		}
		m.plan.Distributed[ch] = now.UTC()
		ev := []store.ChainAppend{stepRecord(m.row.ID, "observe/"+ch, map[string]any{"channel": ch, "by": by, "attested": what, "at": now.UTC(),
			"carries": map[bool][]string{true: {m.plan.Old, m.plan.New}, false: {}}[what == "both"]})}
		if adv, err := advance(m, now, by); err == nil {
			ev = append(ev, adv)
		}
		return ev, nil
	})
}

// AdvanceMove asks for the next step; the gate decides.
func (p *Platform) AdvanceMove(ctx context.Context, tenant, id, by string) error {
	return p.changeMove(ctx, tenant, id, func(m *pkiMove) ([]store.ChainAppend, error) {
		adv, err := advance(m, p.now(), by)
		if err != nil {
			return nil, err
		}
		return []store.ChainAppend{adv}, nil
	})
}

// RecordSwitch notes when issuance began to switch to the new hierarchy.
func (p *Platform) RecordSwitch(ctx context.Context, tenant, id, by, how string) error {
	now := p.now()
	return p.changeMove(ctx, tenant, id, func(m *pkiMove) ([]store.ChainAppend, error) {
		if !m.plan.SwitchedAt.IsZero() {
			return nil, nil // the first record stands: retirement counts from it
		}
		if err := m.plan.RecordSwitch(now); err != nil {
			return nil, err
		}
		return []store.ChainAppend{stepRecord(m.row.ID, "switch", map[string]any{"by": by, "how": how, "switched_at": now.UTC(),
			"retire_after": retireAfter(m.plan)})}, nil
	})
}

type pkiStepPayload struct {
	Plan        string `json:"plan"`
	Action      string `json:"action"` // distribute, switch, retire
	Repo        string `json:"repo,omitempty"`
	File        string `json:"file,omitempty"`
	Certificate string `json:"certificate,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	By          string `json:"by"`
}

// RequestStep queues the pull requests of a step.
func (p *Platform) RequestStep(ctx context.Context, tenant string, pl pkiStepPayload) error {
	m, err := p.loadMove(ctx, tenant, pl.Plan)
	if err != nil {
		return err
	}
	want := map[string]pki.Step{"distribute": pki.Distribute, "switch": pki.Switch, "retire": pki.Retire}[pl.Action]
	if want == 0 {
		return fmt.Errorf("unknown step %q", pl.Action)
	}
	if m.plan.Step != want {
		return fmt.Errorf("the plan is in step %d (%s), not %s", m.plan.Step, m.plan.Step, pl.Action)
	}
	if pl.Action == "switch" && (pl.Repo == "" || pl.File == "" || pl.Certificate == "" || pl.Issuer == "") {
		return errors.New("name the repository, file, Certificate and new issuer")
	}
	_, err = p.DB.Enqueue(ctx, tenant, "pki.step", pl.Plan+"/"+pl.Action+"/"+pl.Repo+"/"+pl.File+"/"+pl.Certificate+"/"+p.now().UTC().Format(time.RFC3339), pl)
	return err
}

// pkiStep opens a step's pull requests: one per repository.
func (p *Platform) pkiStep(ctx context.Context, j *store.Job) error {
	var pl pkiStepPayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return err
	}
	m, err := p.loadMove(ctx, j.Tenant, pl.Plan)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	v, err := p.PKIView(ctx, j.Tenant)
	if err != nil {
		return err
	}
	edits := map[string][]fileEdit{} // repo -> edits
	var manual []string
	switch pl.Action {
	case "distribute":
		if m.plan.Step != pki.Distribute {
			return nil
		}
		for _, id := range m.plan.Channels {
			repo, local := RepoOf(id)
			c, ok := channel(v.ByRepo[repo], local)
			if !ok {
				manual = append(manual, id+": not in the last scan")
				continue
			}
			for _, e := range distributeEdits(c) {
				edits[repo] = append(edits[repo], e)
			}
		}
	case "retire":
		if m.plan.Step != pki.Retire {
			return nil
		}
		for _, id := range m.plan.Channels {
			repo, local := RepoOf(id)
			c, ok := channel(v.ByRepo[repo], local)
			if !ok {
				continue
			}
			es, why := retireEdits(c)
			edits[repo] = append(edits[repo], es...)
			if why != "" {
				manual = append(manual, id+": "+why)
			}
		}
	case "switch":
		if m.plan.Step != pki.Switch {
			return nil
		}
		edits[pl.Repo] = append(edits[pl.Repo], fileEdit{path: pl.File, op: "switch", cert: pl.Certificate, to: pl.Issuer})
	default:
		return nil
	}
	repos := make([]string, 0, len(edits))
	for r := range edits {
		repos = append(repos, r)
	}
	sort.Strings(repos)
	for _, repo := range repos {
		if err := p.openStepPR(ctx, j.Tenant, m, pl, repo, edits[repo], manual); err != nil {
			return err
		}
	}
	return nil
}

// fileEdit is one change to one file: op names it, and apply carries it
// out with the plan's anchors.
type fileEdit struct {
	path string
	op   string // merge, ctb-add, bundle-add, remove, remove-text, switch
	cert string // switch: the Certificate
	to   string // switch: the new issuer
}

func channel(g pki.Graph, local string) (pki.Channel, bool) {
	for _, c := range g.Channels {
		if c.ID == local {
			return c, true
		}
	}
	return pki.Channel{}, false
}

func distributeEdits(c pki.Channel) []fileEdit {
	switch c.Kind {
	case "pem-bundle":
		return []fileEdit{{path: c.File, op: "merge"}}
	case "cluster-trust-bundle":
		return []fileEdit{{path: c.File, op: "ctb-add"}}
	case "trust-manager":
		return []fileEdit{{path: c.File, op: "bundle-add"}}
	case "image":
		var es []fileEdit
		for _, s := range c.Sources {
			for _, cand := range imageSources(c.File, s) {
				es = append(es, fileEdit{path: cand, op: "merge"})
			}
		}
		return es
	}
	return nil
}

func retireEdits(c pki.Channel) ([]fileEdit, string) {
	switch c.Kind {
	case "pem-bundle":
		return []fileEdit{{path: c.File, op: "remove"}}, ""
	case "cluster-trust-bundle":
		return []fileEdit{{path: c.File, op: "remove-text"}}, ""
	case "image":
		var es []fileEdit
		for _, s := range c.Sources {
			for _, cand := range imageSources(c.File, s) {
				es = append(es, fileEdit{path: cand, op: "remove"})
			}
		}
		return es, ""
	case "trust-manager":
		return nil, "remove the old anchor's source from the Bundle (it is read from the cluster, not the repository)"
	}
	return nil, "remove the old anchor by hand"
}

// apply carries out an edit. Every edit is idempotent: a file that already
// has the new anchor, or no longer has the old, comes back unchanged.
func (e fileEdit) apply(src string, newPEM []byte, old string) (string, error) {
	newFP, _ := pki.Fingerprint(newPEM)
	has := pki.AnchorsIn(src)
	switch e.op {
	case "merge":
		if len(has) == 0 {
			return "", errors.New("not a PEM bundle")
		}
		return string(pki.MergeBundle([]byte(src), newPEM)), nil
	case "ctb-add":
		if contains(has, newFP) {
			return src, nil
		}
		return pki.AddToClusterTrustBundle(src, newPEM)
	case "bundle-add":
		if contains(has, newFP) {
			return src, nil
		}
		return pki.AddBundleSource(src, newPEM)
	case "remove":
		if !contains(has, old) {
			return src, nil
		}
		b, err := pki.RemoveFromBundle([]byte(src), old)
		return string(b), err
	case "remove-text":
		if !contains(has, old) {
			return src, nil
		}
		return pki.RemoveFromText(src, old)
	case "switch":
		return pki.SwitchCertManagerIssuer(src, e.cert, e.to)
	}
	return "", fmt.Errorf("unknown edit %q", e.op)
}

// openStepPR reads each file on the default branch, applies the edits,
// and opens (or updates) one pull request for the repository.
func (p *Platform) openStepPR(ctx context.Context, tenant string, m pkiMove, pl pkiStepPayload, repo string, es []fileEdit, manual []string) error {
	v, err := p.PKIView(ctx, tenant)
	if err != nil {
		return err
	}
	rid, ok := v.RepoIDs[repo]
	if !ok {
		return nil
	}
	r, live, err := p.DB.RepoByID(ctx, tenant, rid)
	if err != nil || !live {
		return err
	}
	if ok, err := p.DB.InstallationUsable(ctx, tenant, r.Installation); err != nil || !ok {
		return err
	}
	owner, name, _ := strings.Cut(r.FullName, "/")
	c := p.Broker.Client(ghapp.ChangeScope(r.Installation, name))
	before, after := map[string]string{}, map[string]string{}
	var skipped []string
	for _, e := range es {
		cur, ok := after[e.path]
		if !ok {
			src, err := ghapp.ReadFile(ctx, c, owner, name, e.path)
			if ghapp.IsStatus(err, 404) {
				continue // an image's COPY source tried at the other path
			}
			if err != nil {
				return err
			}
			before[e.path], cur = src, src
		}
		out, err := e.apply(cur, []byte(m.row.NewPEM), m.plan.Old)
		if err != nil {
			skipped = append(skipped, e.path+": "+err.Error())
			continue
		}
		after[e.path] = out
	}
	var files []ghapp.FileChange
	var paths []string
	for pth, out := range after {
		if out != before[pth] {
			files = append(files, ghapp.FileChange{Path: pth, Before: before[pth], After: out})
			paths = append(paths, pth)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	sort.Strings(paths)
	if len(files) == 0 {
		return nil // already done, or nothing in this repository to change
	}
	branch := fmt.Sprintf("autopilot/pki-%s-%s", m.row.ID[:8], pl.Action)
	if pl.Action == "switch" {
		branch += "-" + shortFID(pl.File + "/" + pl.Certificate)[:8]
	}
	prior := ""
	for _, pr := range m.row.PRs {
		if pr.Branch == branch && pr.Repo == repo {
			prior = pr.Commit
		}
	}
	title, body := stepPR(m, pl, paths, skipped, manual)
	o, err := ghapp.OpenChange(ctx, c, ghapp.ChangeRequest{Owner: owner, Repo: name, Branch: branch, PriorCommit: prior, Title: title, Body: body,
		CommitMessage: "autopilot: " + title, Files: files})
	switch {
	case errors.Is(err, ghapp.ErrStale), errors.Is(err, ghapp.ErrHuman), errors.Is(err, ghapp.ErrWorkflow):
		return p.changeMove(ctx, tenant, m.row.ID, func(mm *pkiMove) ([]store.ChainAppend, error) {
			return []store.ChainAppend{stepRecord(mm.row.ID, pl.Action+"/"+repo+"/blocked/"+p.now().UTC().Format(time.RFC3339),
				map[string]any{"repo": repo, "error": err.Error()})}, nil
		})
	case err != nil:
		return err
	}
	return p.changeMove(ctx, tenant, m.row.ID, func(mm *pkiMove) ([]store.ChainAppend, error) {
		found := false
		for i, pr := range mm.row.PRs {
			if pr.Branch == branch && pr.Repo == repo {
				mm.row.PRs[i].Number, mm.row.PRs[i].Commit, mm.row.PRs[i].Files, found = o.PR, o.CommitSHA, paths, true
			}
		}
		if !found {
			mm.row.PRs = append(mm.row.PRs, store.PKIPR{Step: int(mm.plan.Step), Repo: repo, RepoID: rid, Branch: branch, Number: o.PR, Commit: o.CommitSHA, Files: paths})
		}
		return []store.ChainAppend{stepRecord(mm.row.ID, pl.Action+"/"+repo+"/"+o.CommitSHA, map[string]any{"by": pl.By, "repo": repo,
			"pull_request": o.PR, "commit": o.CommitSHA, "files": paths, "skipped": skipped, "manual": manual})}, nil
	})
}

func stepPR(m pkiMove, pl pkiStepPayload, paths, skipped, manual []string) (string, string) {
	var b strings.Builder
	var title string
	switch pl.Action {
	case "distribute":
		title = "PKI move, step 2 of 5: trust the new CA alongside the old"
		fmt.Fprintf(&b, "**Why.** Relying parties must trust the new CA before any certificate from it is presented. This adds the new anchor "+
			"(`%s`) and keeps the old one (`%s`), so certificates from either hierarchy stay valid.\n\n", short(m.plan.New), short(m.plan.Old))
	case "switch":
		title = fmt.Sprintf("PKI move, step 4 of 5: issue %s from %s", pl.Certificate, pl.Issuer)
		fmt.Fprintf(&b, "**Why.** Every relying party has accepted a certificate from the new hierarchy through its running process (step 3). "+
			"This points Certificate `%s` at issuer `%s`. Both anchors stay distributed, so this can be reverted at any time.\n\n", pl.Certificate, pl.Issuer)
	case "retire":
		title = "PKI move, step 5 of 5: remove the old CA"
		fmt.Fprintf(&b, "**Why.** Every certificate the old hierarchy issued has expired: issuance switched at %s, and the gate waited W + L + S "+
			"(%s + %s + %s) until %s. This removes the old anchor (`%s`).\n\n", m.plan.SwitchedAt.UTC().Format(time.RFC3339),
			m.plan.SwitchSpan, m.plan.MaxLife, m.plan.Skew, m.plan.RetireAfter().UTC().Format(time.RFC3339), short(m.plan.Old))
	}
	b.WriteString("**Files.**\n")
	for _, f := range paths {
		fmt.Fprintf(&b, "- `%s`\n", f)
	}
	for _, s := range skipped {
		fmt.Fprintf(&b, "\nNot changed: %s.\n", s)
	}
	if len(manual) > 0 {
		b.WriteString("\n**By hand.** These channels are not in a repository the platform can change:\n")
		for _, s := range manual {
			fmt.Fprintf(&b, "- %s\n", s)
		}
	}
	fmt.Fprintf(&b, "\n**Rollback.** %s.\n\nThe platform re-scans after the merge and records what it sees in the move's evidence; "+
		"the next step's gate opens on that, not on this pull request.\n", sentence(m.plan.Rollback()))
	return title, b.String()
}

// observePKI is run after each repository scan: it stores the graph and
// moves plans on what the scan now shows. In step 2 a channel is
// distributed when it carries the new anchor (and the old, where the
// repository shows it); in step 5 a plan is done when no channel carries
// the old anchor.
func (p *Platform) savePKI(ctx context.Context, tenant string, sp scanPayload, sha string, g *pki.Graph) error {
	var b []byte
	if g != nil {
		b, _ = json.Marshal(g)
	}
	if err := p.DB.SavePKIGraph(ctx, tenant, sp.RepoID, sha, b, p.now(), g == nil); err != nil {
		return err
	}
	plans, err := p.DB.PKIPlans(ctx, tenant)
	if err != nil {
		return err
	}
	var v *PKIView
	for _, row := range plans {
		if row.Step != int(pki.Distribute) && row.Step != int(pki.Retire) {
			continue
		}
		if v == nil {
			vv, err := p.PKIView(ctx, tenant)
			if err != nil {
				return err
			}
			v = &vv
		}
		now := p.now()
		err := p.changeMove(ctx, tenant, row.ID, func(m *pkiMove) ([]store.ChainAppend, error) {
			var ev []store.ChainAppend
			switch m.plan.Step {
			case pki.Distribute:
				for _, id := range m.plan.Channels {
					if _, done := m.plan.Distributed[id]; done {
						continue
					}
					hasNew, visible := v.carries(id, m.plan.New)
					hasOld, _ := v.carries(id, m.plan.Old)
					if hasNew && (hasOld || !visible || kindOf(*v, id) == "trust-manager") {
						m.plan.Distributed[id] = now.UTC()
						ev = append(ev, stepRecord(m.row.ID, "observe/"+id, map[string]any{"channel": id, "carries": []string{m.plan.Old, m.plan.New},
							"scan": sha, "repo": sp.Owner + "/" + sp.Repo, "at": now.UTC()}))
					}
				}
				if adv, err := advance(m, now, "re-scan"); err == nil {
					ev = append(ev, adv)
				}
			case pki.Retire:
				for _, id := range m.plan.Channels {
					if old, _ := v.carries(id, m.plan.Old); old {
						return ev, nil
					}
				}
				if adv, err := advance(m, now, "re-scan"); err == nil {
					ev = append(ev, adv)
				}
			}
			if len(ev) == 0 {
				return nil, nil
			}
			return ev, nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func kindOf(v PKIView, id string) string {
	repo, local := RepoOf(id)
	c, _ := channel(v.ByRepo[repo], local)
	return c.Kind
}

// pkiMerged records a step's pull request merged; the switch's merge is
// the time issuance began to switch.
func (p *Platform) pkiMerged(ctx context.Context, tenant, branch string, merged bool) error {
	if !merged {
		return nil
	}
	row, err := p.DB.PKIPlanByBranch(ctx, tenant, branch)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	now := p.now()
	err = p.changeMove(ctx, tenant, row.ID, func(m *pkiMove) ([]store.ChainAppend, error) {
		var ev []store.ChainAppend
		for i, pr := range m.row.PRs {
			if pr.Branch == branch && pr.MergedAt == nil {
				t := now.UTC()
				m.row.PRs[i].MergedAt = &t
				ev = append(ev, stepRecord(m.row.ID, "merged/"+pr.Repo+"/"+branch, map[string]any{"repo": pr.Repo, "pull_request": pr.Number, "branch": branch, "at": t}))
			}
		}
		if len(ev) == 0 {
			return nil, nil
		}
		return ev, nil
	})
	if err != nil || !strings.Contains(branch, "-switch") {
		return err
	}
	return p.RecordSwitch(ctx, tenant, row.ID, "webhook", "merge of "+branch)
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
