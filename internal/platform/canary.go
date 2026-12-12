package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/canary"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/logtap"
	"github.com/paymanprime/rotation_pqc/internal/rollout"
	"github.com/paymanprime/rotation_pqc/internal/runner"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// A canary compares the hosts that have a change (the canary arm) with
// those that do not (the control arm), window by window, from their logs,
// which a runner in the customer's network reads. It recommends promote,
// roll back, or that there is too little traffic to tell; the customer's
// deployment system moves traffic, never the platform.

// CanaryArm is where one side of the comparison logs: files a runner
// reads, or a load balancer's connection logs in the customer's bucket.
type CanaryArm struct {
	Runner string   `json:"runner,omitempty"`
	Access string   `json:"access,omitempty"` // nginx access log, with $ssl_curve in its format
	Error  string   `json:"error,omitempty"`  // nginx error log, at level info for the canary's duration
	Format string   `json:"format,omitempty"` // the access log's log_format
	SSHD   string   `json:"sshd,omitempty"`   // sshd's log, for an sshd change (DEBUG1 on the canary host)
	ALB    *ALBLogs `json:"alb,omitempty"`
}

// ALBLogs names a load balancer's connection logs (Section 6.2), read by
// the worker through one of the tenant's AWS connections: the role needs
// s3:ListBucket and s3:GetObject on the prefix. The runner is not
// involved. Port picks the listener that is this arm; the logs carry no
// user agent, so there are no client classes and the pooled test decides.
type ALBLogs struct {
	Connection string `json:"connection"`
	Region     string `json:"region"`
	Bucket     string `json:"bucket"`
	Prefix     string `json:"prefix"`
	Port       int    `json:"port"`
}

func (a ALBLogs) source() string {
	return fmt.Sprintf("%s|%s|%s|%s", a.Connection, a.Region, a.Bucket, a.Prefix)
}

// ALBReadPolicy is the statement the customer adds to the connection's
// role so a canary can read connection logs.
func ALBReadPolicy(bucket, prefix string) map[string]any {
	return map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{
			{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::" + bucket,
				"Condition": map[string]any{"StringLike": map[string]string{"s3:prefix": prefix + "*"}}},
			{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::" + bucket + "/" + prefix + "*"},
		},
	}
}

// CanaryStep is one step of the customer's rollout: which hosts have the
// change and which do not yet. A step with no control arm (the last one,
// usually) is watched by the soak alone.
type CanaryStep struct {
	Name    string     `json:"name"`
	Canary  CanaryArm  `json:"canary"`
	Control *CanaryArm `json:"control,omitempty"`
}

// CanarySpec is a canary's settings.
type CanarySpec struct {
	Steps  []CanaryStep  `json:"steps"`
	Window time.Duration `json:"window"` // five minutes
	Config canary.Config `json:"config"`
	// Baseline is the failure rate a soak tests against when no control
	// arm has been measured yet.
	Baseline float64 `json:"baseline"`
}

// canaryPlan is the rollout plan with what the soak needs.
type canaryPlan struct {
	rollout.Plan
	Baseline float64 `json:"baseline,omitempty"` // the control arm's failure rate in the last two-arm step
	Missed   int     `json:"missed,omitempty"`   // windows the runner did not answer in time
	// S3After is, per connection-log source, the last object read.
	S3After map[string]string `json:"s3_after,omitempty"`
	Silent  int               `json:"silent,omitempty"` // of those, in a row
}

// CanaryGiveUp is how many windows in a row the runner may miss before
// the canary stops: an hour of five-minute windows.
const CanaryGiveUp = 12

// TapFormat is the access log format the templates propose: the tap needs
// $ssl_curve, and $connection_requests to count connections, not requests.
const TapFormat = `$time_iso8601 $remote_addr $connection_requests $ssl_protocol $ssl_curve "$http_user_agent" $status`

// DefaultCanary is the controller and window of Section 5 of the Stage 3
// plan: k = 2, α = 5%, β = 10%, five-minute windows, a day at most.
func DefaultCanary() CanarySpec {
	return CanarySpec{Window: 5 * time.Minute, Config: canary.Default(), Baseline: 0.005}
}

// Check reports what is wrong with a spec, if anything. Steps after the
// first may leave their arms empty until they are deployed (NextStep).
func (s CanarySpec) Check() error {
	if len(s.Steps) == 0 {
		return errors.New("a rollout needs at least one step")
	}
	for i, st := range s.Steps {
		if i > 0 && st.Canary.Runner == "" && st.Canary.ALB == nil && st.Control == nil {
			if st.Name == "" {
				return fmt.Errorf("step %d has no name", i+1)
			}
			continue
		}
		if err := st.check(i == 0); err != nil {
			return err
		}
	}
	if s.Config.RelRisk <= 1 || s.Config.Alpha <= 0 || s.Config.Beta <= 0 {
		return errors.New("the controller's settings are out of range")
	}
	return nil
}

func (st CanaryStep) check(first bool) error {
	if st.Name == "" {
		return errors.New("each step needs a name")
	}
	if first && st.Control == nil {
		return errors.New("the first step needs a control arm: hosts without the change to compare with")
	}
	for _, a := range []*CanaryArm{&st.Canary, st.Control} {
		if a == nil {
			continue
		}
		if a.ALB != nil {
			if a.ALB.Connection == "" || a.ALB.Region == "" || a.ALB.Bucket == "" {
				return fmt.Errorf("step %q: connection logs need the AWS connection, region and bucket", st.Name)
			}
			if a.Runner != "" || a.Access != "" || a.Error != "" || a.SSHD != "" {
				return fmt.Errorf("step %q: an arm reads connection logs or files, not both", st.Name)
			}
			continue
		}
		if a.Runner == "" {
			return fmt.Errorf("step %q: each arm needs the runner that reads its logs", st.Name)
		}
		if a.SSHD == "" && a.Access == "" && a.Error == "" {
			return fmt.Errorf("step %q: each arm needs its logs: nginx access and error logs, or sshd's log", st.Name)
		}
		if a.Access != "" && !strings.Contains(a.Format, "$ssl_curve") {
			return fmt.Errorf("step %q: the access log's format must include $ssl_curve", st.Name)
		}
	}
	return nil
}

type canaryJob struct {
	Canary string           `json:"canary"`
	Step   int              `json:"step"`
	N      int              `json:"n"`     // window number in the step; 0 marks where the logs end
	Phase  string           `json:"phase"` // ask, collect
	Asked  time.Time        `json:"asked"`
	Try    int              `json:"try"`
	Jobs   map[string]int64 `json:"jobs,omitempty"` // arm/file -> runner job
	// Mark is set when some log had no cursor yet (window 0, or after a
	// missed mark): the window only marks where the logs end.
	Mark bool `json:"mark,omitempty"`
}

// CanaryPoll is how often the collect phase looks for the runner's
// results, and CanaryPatience how long it waits for them.
var (
	CanaryPoll     = 15 * time.Second
	CanaryPatience = 4 * time.Minute
)

// StartCanary records a canary for a change and asks the runners where
// each log ends now: windows start from there.
func (p *Platform) StartCanary(ctx context.Context, tenant, change string, spec CanarySpec, by string) (string, error) {
	if err := spec.Check(); err != nil {
		return "", err
	}
	c, err := p.DB.ChangeByID(ctx, tenant, change)
	if err != nil {
		return "", err
	}
	if c.Status != "open" && c.Status != "merged" {
		return "", fmt.Errorf("the change is %s: a canary watches a change that is being deployed", c.Status)
	}
	plan := canaryPlan{Plan: rollout.Plan{State: rollout.Running}}
	for _, s := range spec.Steps {
		plan.Steps = append(plan.Steps, rollout.Step{Name: s.Name})
	}
	sb, _ := json.Marshal(spec)
	pb, _ := json.Marshal(plan)
	id, err := p.DB.NewCanary(ctx, tenant, change, sb, pb, by)
	if err != nil {
		return "", err
	}
	_, err = p.DB.Enqueue(ctx, tenant, "canary.window", fmt.Sprintf("%s/0/0/ask", id), canaryJob{Canary: id, Step: 0, N: 0, Phase: "ask"})
	return id, err
}

// NextStep is the customer saying that the next step of the rollout is
// deployed, with the hosts it compares (no control arm: the soak decides).
func (p *Platform) NextStep(ctx context.Context, tenant, id string, step CanaryStep) error {
	c, spec, plan, err := p.loadCanary(ctx, tenant, id)
	if err != nil {
		return err
	}
	if c.State != "waiting" {
		return fmt.Errorf("the canary is %s, not waiting for the next step", c.State)
	}
	if step.Name == "" {
		step.Name = spec.Steps[plan.At].Name
	}
	if err := step.check(false); err != nil {
		return err
	}
	spec.Steps[plan.At] = step
	c.State = "marking"
	if err := p.saveCanary(ctx, tenant, c, spec, plan, nil); err != nil {
		return err
	}
	_, err = p.DB.Enqueue(ctx, tenant, "canary.window", fmt.Sprintf("%s/%d/0/ask", id, plan.At), canaryJob{Canary: id, Step: plan.At, N: 0, Phase: "ask"})
	return err
}

// StopCanary ends a canary at a person's request.
func (p *Platform) StopCanary(ctx context.Context, tenant, id, by string) error {
	c, spec, plan, err := p.loadCanary(ctx, tenant, id)
	if err != nil {
		return err
	}
	if c.State == "done" || c.State == "rolled-back" || c.State == "stopped" {
		return nil
	}
	c.State, c.Note = "stopped", "stopped by "+by
	return p.saveCanary(ctx, tenant, c, spec, plan, nil)
}

func (p *Platform) loadCanary(ctx context.Context, tenant, id string) (store.Canary, CanarySpec, canaryPlan, error) {
	var spec CanarySpec
	var plan canaryPlan
	c, err := p.DB.CanaryByID(ctx, tenant, id)
	if err != nil {
		return c, spec, plan, err
	}
	if err := json.Unmarshal(c.Spec, &spec); err != nil {
		return c, spec, plan, err
	}
	err = json.Unmarshal(c.Plan, &plan)
	return c, spec, plan, err
}

func (p *Platform) saveCanary(ctx context.Context, tenant string, c store.Canary, spec CanarySpec, plan canaryPlan, cursors map[string]runner.Cursor) error {
	c.Spec, _ = json.Marshal(spec)
	c.Plan, _ = json.Marshal(plan)
	if cursors != nil {
		c.Cursors, _ = json.Marshal(cursors)
	}
	return p.DB.UpdateCanary(ctx, tenant, c)
}

// files names the logs an arm is read from, with the runner job kind for each.
func (a CanaryArm) files() map[string]string {
	out := map[string]string{}
	if a.Access != "" {
		out["access"] = "nginx-access"
	}
	if a.Error != "" {
		out["error"] = "nginx-error"
	}
	if a.SSHD != "" {
		out["sshd"] = "sshd-log"
	}
	return out
}

func (a CanaryArm) path(file string) string {
	return map[string]string{"access": a.Access, "error": a.Error, "sshd": a.SSHD}[file]
}

func (p *Platform) canaryWindow(ctx context.Context, j *store.Job) error {
	var cj canaryJob
	if err := json.Unmarshal(j.Payload, &cj); err != nil {
		return err
	}
	c, spec, plan, err := p.loadCanary(ctx, j.Tenant, cj.Canary)
	if err != nil {
		return err
	}
	if (c.State != "marking" && c.State != "watching" && c.State != "soak") || plan.At != cj.Step {
		return nil // stopped, decided or moved on since this job was queued
	}
	step := spec.Steps[cj.Step]
	cursors := map[string]runner.Cursor{}
	json.Unmarshal(c.Cursors, &cursors)
	arms := map[string]*CanaryArm{"canary": &step.Canary}
	if step.Control != nil && c.State != "soak" {
		arms["control"] = step.Control
	}
	key := func(arm, file string) string { return fmt.Sprintf("%d/%s/%s", cj.Step, arm, file) }

	if cj.Phase == "ask" {
		jobs := map[string]int64{}
		mark := cj.N == 0
		for name, a := range arms {
			for file := range a.files() {
				if _, ok := cursors[key(name, file)]; !ok {
					mark = true
				}
			}
			if a.ALB != nil && plan.S3After[a.ALB.source()] == "" {
				mark = true
			}
		}
		for name, a := range arms {
			for file, kind := range a.files() {
				rj := runner.Job{Kind: kind, Path: a.path(file), Format: a.Format, Runner: a.Runner}
				if cur, ok := cursors[key(name, file)]; ok && !mark {
					rj.Cursor = &cur
				} else {
					rj.Cursor = &runner.Cursor{Offset: -1}
				}
				id, err := p.RunnerJob(ctx, j.Tenant, fmt.Sprintf("canary/%s/%s/%d", c.ID, key(name, file), cj.N), rj)
				if err != nil {
					return err
				}
				jobs[name+"/"+file] = id
			}
		}
		next := canaryJob{Canary: c.ID, Step: cj.Step, N: cj.N, Phase: "collect", Asked: p.now().UTC(), Try: 1, Jobs: jobs, Mark: mark}
		_, err := p.DB.EnqueueAfter(ctx, j.Tenant, "canary.window", fmt.Sprintf("%s/%d/%d/collect/1", c.ID, cj.Step, cj.N), next, CanaryPoll)
		return err
	}

	// Collect: every arm's result, or wait a little longer.
	results := map[string]*runner.Result{}
	for k, id := range cj.Jobs {
		r, done, err := p.RunnerResult(ctx, j.Tenant, id)
		if err != nil {
			return err
		}
		if !done {
			if p.now().Sub(cj.Asked) < CanaryPatience {
				cj.Try++
				_, err := p.DB.EnqueueAfter(ctx, j.Tenant, "canary.window", fmt.Sprintf("%s/%d/%d/collect/%d", c.ID, cj.Step, cj.N, cj.Try), cj, CanaryPoll)
				return err
			}
			// The runner did not answer: this window is skipped, and the
			// next read covers both, from the same cursors.
			plan.Missed++
			plan.Silent++
			plan.Log = append(plan.Log, fmt.Sprintf("%s: step %d window %d: no answer from runner for %s", p.now().UTC().Format(time.RFC3339), cj.Step, cj.N, k))
			if plan.Silent >= CanaryGiveUp {
				c.State = "stopped"
				c.Note = fmt.Sprintf("the runner has not answered for %d windows: check that it is running and enrolled, then start a new canary", plan.Silent)
				return p.saveCanary(ctx, j.Tenant, c, spec, plan, nil)
			}
			if err := p.saveCanary(ctx, j.Tenant, c, spec, plan, nil); err != nil {
				return err
			}
			return p.nextWindow(ctx, j.Tenant, c.ID, cj.Step, cj.N+1, spec.Window)
		}
		if r.Refused != "" || r.Error != "" {
			c.State = "stopped"
			c.Note = fmt.Sprintf("the runner could not read %s: %s%s", k, r.Refused, r.Error)
			return p.saveCanary(ctx, j.Tenant, c, spec, plan, nil)
		}
		results[k] = r
	}
	for k, r := range results {
		if r.Cursor != nil {
			arm, file, _ := strings.Cut(k, "/")
			cursors[key(arm, file)] = *r.Cursor
		}
	}
	// Connection logs, read here by the worker; one read per source even
	// when both arms are listeners of one load balancer.
	albLines := map[string][]string{}
	for _, a := range arms {
		if a.ALB == nil {
			continue
		}
		src := a.ALB.source()
		if _, done := albLines[src]; done {
			continue
		}
		lines, after, err := p.readALB(ctx, j.Tenant, *a.ALB, plan.S3After[src], cj.Mark)
		if errors.Is(err, errALBAccess) {
			c.State, c.Note = "stopped", err.Error()
			return p.saveCanary(ctx, j.Tenant, c, spec, plan, nil)
		}
		if err != nil {
			return err
		}
		if plan.S3After == nil {
			plan.S3After = map[string]string{}
		}
		plan.S3After[src] = after
		albLines[src] = lines
	}
	plan.Silent = 0
	if cj.Mark { // marked: windows start now
		if c.State == "marking" {
			c.State = "watching"
			if step.Control == nil {
				c.State = "soak"
			}
		}
		if err := p.saveCanary(ctx, j.Tenant, c, spec, plan, cursors); err != nil {
			return err
		}
		return p.nextWindow(ctx, j.Tenant, c.ID, cj.Step, cj.N+1, spec.Window)
	}
	tallies := map[string]*logtap.Tally{"canary": logtap.NewTally(), "control": logtap.NewTally()}
	for name, a := range arms {
		if a.ALB != nil {
			logtap.ALBListener(albLines[a.ALB.source()], a.ALB.Port, tallies[name])
		}
	}
	for k, r := range results {
		arm, _, _ := strings.Cut(k, "/")
		tallies[arm].Merge(r.Tally)
		if r.Rotated {
			plan.Log = append(plan.Log, fmt.Sprintf("step %d window %d: %s was rotated; read from its start", cj.Step, cj.N, k))
		}
	}
	var d canary.Decision
	if c.State == "soak" {
		n, f := tallies["canary"].Totals()
		wb, _ := json.Marshal([]canary.Window{{Class: "all", Canary: canary.Counts{Handshakes: n, Failures: f}}})
		if _, err := p.DB.AddCanaryWindow(ctx, j.Tenant, c.ID, cj.Step, cj.N, true, wb); err != nil {
			return err
		}
		d, err = p.replaySoak(ctx, j.Tenant, c.ID, cj.Step, spec, plan)
	} else {
		ws := rollout.Windows(tallies["canary"], tallies["control"])
		wb, _ := json.Marshal(ws)
		if _, err := p.DB.AddCanaryWindow(ctx, j.Tenant, c.ID, cj.Step, cj.N, false, wb); err != nil {
			return err
		}
		d, err = p.replay(ctx, j.Tenant, c.ID, cj.Step, spec)
	}
	if err != nil {
		return err
	}
	if d.Action == canary.Continue {
		if err := p.saveCanary(ctx, j.Tenant, c, spec, plan, cursors); err != nil {
			return err
		}
		return p.nextWindow(ctx, j.Tenant, c.ID, cj.Step, cj.N+1, spec.Window)
	}
	return p.decide(ctx, j.Tenant, c, spec, plan, cursors, cj, d)
}

func (p *Platform) nextWindow(ctx context.Context, tenant, id string, step, n int, every time.Duration) error {
	_, err := p.DB.EnqueueAfter(ctx, tenant, "canary.window", fmt.Sprintf("%s/%d/%d/ask", id, step, n),
		canaryJob{Canary: id, Step: step, N: n, Phase: "ask"}, every)
	return err
}

// replay runs a fresh controller over every two-arm window of the step:
// the decision follows from the stored windows alone, so anyone can check it.
func (p *Platform) replay(ctx context.Context, tenant, id string, step int, spec CanarySpec) (canary.Decision, error) {
	rows, err := p.DB.CanaryWindows(ctx, tenant, id, step, false)
	if err != nil {
		return canary.Decision{}, err
	}
	var all [][]canary.Window
	classes := map[string]bool{}
	for _, b := range rows {
		var ws []canary.Window
		json.Unmarshal(b, &ws)
		all = append(all, ws)
		for _, w := range ws {
			classes[w.Class] = true
		}
	}
	ctl := canary.New(spec.Config, len(classes))
	var d canary.Decision
	for _, ws := range all {
		d = ctl.Observe(ws...)
	}
	return d, nil
}

// replaySoak runs the one-sample test over the step's soak windows,
// against the control arm's failure rate (or the spec's baseline). A soak
// that reaches its limit without evidence against the change promotes it:
// the lab result stands.
func (p *Platform) replaySoak(ctx context.Context, tenant, id string, step int, spec CanarySpec, plan canaryPlan) (canary.Decision, error) {
	rows, err := p.DB.CanaryWindows(ctx, tenant, id, step, true)
	if err != nil {
		return canary.Decision{}, err
	}
	p0 := plan.Baseline
	if p0 <= 0 {
		p0 = spec.Baseline
	}
	if p0 <= 0 {
		p0 = 0.005
	}
	p1 := math.Min(spec.Config.RelRisk*p0, 0.5)
	s := canary.NewSPRT(p0, p1, spec.Config.Alpha, spec.Config.Beta)
	d := canary.Decision{Action: canary.Continue}
	tot := canary.Counts{}
	for _, b := range rows {
		var ws []canary.Window
		json.Unmarshal(b, &ws)
		for _, w := range ws {
			tot.Handshakes += w.Canary.Handshakes
			tot.Failures += w.Canary.Failures
			switch s.ObserveCounts(w.Canary.Handshakes, w.Canary.Failures) {
			case +1:
				d.Action, d.Reason = canary.Rollback, fmt.Sprintf("soak: %d of %d handshakes failed, above %.2f%% (%.1f times the control's %.2f%%)",
					tot.Failures, tot.Handshakes, 100*p1, spec.Config.RelRisk, 100*p0)
			case -1:
				d.Action, d.Reason = canary.Promote, fmt.Sprintf("soak: %d of %d handshakes failed, consistent with the control's %.2f%%", tot.Failures, tot.Handshakes, 100*p0)
			}
		}
		if d.Action != canary.Continue {
			break
		}
	}
	if d.Action == canary.Continue && spec.Config.MaxWindows > 0 && len(rows) >= spec.Config.MaxWindows {
		d.Action, d.Reason = canary.Promote, fmt.Sprintf("soak of %d windows without evidence against the change: the lab result stands", len(rows))
	}
	d.LLR = s.LLR()
	d.Upper = math.Log((1 - spec.Config.Beta) / spec.Config.Alpha)
	d.Lower = math.Log(spec.Config.Beta / (1 - spec.Config.Alpha))
	d.Totals = map[string][2]canary.Counts{"all": {tot, {}}}
	return d, nil
}

// decide records a decision, moves the plan and tells the pull request.
func (p *Platform) decide(ctx context.Context, tenant string, c store.Canary, spec CanarySpec, plan canaryPlan, cursors map[string]runner.Cursor, cj canaryJob, d canary.Decision) error {
	tb, _ := json.Marshal(d.Totals)
	soak := c.State == "soak"
	added, err := p.DB.AddCanaryDecision(ctx, tenant, store.CanaryDecision{ChangeID: c.ChangeID, CanaryID: c.ID, Step: cj.Step,
		Action: string(d.Action), Reason: d.Reason, LLR: d.LLR, Totals: tb, Windows: cj.N})
	if err != nil {
		return err
	}
	step := plan.Steps[plan.At].Name
	next := plan.Apply(d)
	switch {
	case d.Action == canary.Insufficient && !soak:
		// Too little traffic to compare: the soak decides, against the
		// failure rate the control arm showed meanwhile.
		var h, f int
		for _, t := range d.Totals {
			h, f = h+t[1].Handshakes, f+t[1].Failures
		}
		plan.Baseline = (float64(f) + 0.5) / (float64(h) + 1)
		plan.State = rollout.Running
		c.State = "soak"
	case d.Action == canary.Rollback:
		c.State = "rolled-back"
	case d.Action == canary.Promote && plan.State == rollout.Done:
		c.State = "done"
	case d.Action == canary.Promote:
		// Keep the control's failure rate for a later step with no control.
		if !soak {
			var h, f int
			for _, t := range d.Totals {
				h, f = h+t[1].Handshakes, f+t[1].Failures
			}
			if h > 0 {
				plan.Baseline = (float64(f) + 0.5) / (float64(h) + 1)
			}
		}
		c.State = "waiting"
	}
	if err := p.saveCanary(ctx, tenant, c, spec, plan, cursors); err != nil {
		return err
	}
	if c.State == "soak" {
		if err := p.nextWindow(ctx, tenant, c.ID, cj.Step, cj.N+1, spec.Window); err != nil {
			return err
		}
	}
	if added {
		p.commentDecision(ctx, tenant, c, step, d, next)
	}
	return nil
}

// commentDecision posts the decision and its counts on the change's pull
// request. A failure to post is logged, not retried: the board has it.
func (p *Platform) commentDecision(ctx context.Context, tenant string, c store.Canary, step string, d canary.Decision, next string) {
	ch, err := p.DB.ChangeByID(ctx, tenant, c.ChangeID)
	if err != nil || ch.PR == 0 || p.Broker == nil {
		return
	}
	f, err := p.DB.FindingByID(ctx, tenant, ch.FindingID)
	if err != nil || f.Source != "repo" {
		return // GitLab merge requests get no comment yet; the board has the decision
	}
	var loc struct{ Repo string }
	json.Unmarshal(f.Location, &loc)
	repo, inst, ok := p.repoInstallation(ctx, tenant, loc.Repo)
	if !ok {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**Canary, %s: %s.** %s\n\n", step, d.Action, sentence(d.Reason))
	if next != "" {
		fmt.Fprintf(&b, "Next: %s.\n\n", strings.TrimSuffix(next, "."))
	}
	b.WriteString("| Class | Canary handshakes | Canary failures | Control handshakes | Control failures |\n|---|---:|---:|---:|---:|\n")
	for class, t := range d.Totals {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d |\n", class, t[0].Handshakes, t[0].Failures, t[1].Handshakes, t[1].Failures)
	}
	fmt.Fprintf(&b, "\nLog-likelihood ratio %.2f (roll back at %.2f, promote at %.2f). The platform does not move traffic: your deployment does.\n", d.LLR, d.Upper, d.Lower)
	owner, name, _ := strings.Cut(repo, "/")
	if err := ghapp.Comment(ctx, p.Broker.Client(ghapp.ChangeScope(inst, name)), owner, name, ch.PR, b.String()); err != nil && p.Log != nil {
		p.Log.Warn("canary comment", "canary", c.ID, "err", err)
	}
}

// repoInstallation finds a repository of the tenant by its full name.
func (p *Platform) repoInstallation(ctx context.Context, tenant, full string) (string, int64, bool) {
	repos, err := p.DB.Repos(ctx, tenant)
	if err != nil {
		return "", 0, false
	}
	for _, r := range repos {
		if r.FullName == full {
			return r.FullName, r.Installation, true
		}
	}
	return "", 0, false
}

var errALBAccess = errors.New("cannot read the connection logs")

// readALB lists the connection-log objects after the last one read and
// returns their lines. When marking, it reads nothing and returns where the
// logs end. AWS delivers a file per load-balancer node every five minutes,
// a few minutes late; a window reads whatever arrived since the last.
func (p *Platform) readALB(ctx context.Context, tenant string, a ALBLogs, after string, mark bool) ([]string, string, error) {
	conn, err := p.DB.AWSConnectionByID(ctx, tenant, a.Connection)
	if err != nil || conn.Removed {
		return nil, after, fmt.Errorf("%w: the AWS connection is gone", errALBAccess)
	}
	if p.AWS == nil {
		return nil, after, errors.New("no AWS client")
	}
	c, err := p.AWS.For(ctx, conn.RoleARN, conn.ExternalID, "autopilot-canary-"+tenant[:min(8, len(tenant))])
	if err != nil {
		return nil, after, err
	}
	if after == "" {
		after = a.Prefix // every key under the prefix sorts after it
	}
	objs, err := c.ListObjects(ctx, a.Region, a.Bucket, a.Prefix, after, ALBMaxObjects)
	if err != nil {
		if strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "NoSuchBucket") {
			return nil, after, fmt.Errorf("%w: the role of the AWS connection cannot list s3://%s/%s (%v); check the bucket and add the read policy shown on the canary form", errALBAccess, a.Bucket, a.Prefix, err)
		}
		return nil, after, err
	}
	if len(objs) > 0 {
		after = objs[len(objs)-1].Key
	}
	if mark {
		return nil, after, nil
	}
	var lines []string
	for _, o := range objs {
		b, err := c.GetObject(ctx, a.Region, a.Bucket, o.Key, ALBMaxBytes)
		if err != nil {
			if strings.Contains(err.Error(), "403") {
				return nil, after, fmt.Errorf("%w: the role cannot read %s", errALBAccess, o.Key)
			}
			return nil, after, err
		}
		lines = append(lines, strings.Split(strings.TrimRight(string(b), "\n"), "\n")...)
	}
	return lines, after, nil
}

// Bounds on one window's reading of connection logs.
var (
	ALBMaxObjects       = 500
	ALBMaxBytes   int64 = 256 << 20
)
