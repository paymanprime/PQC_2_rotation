package lab

import (
	"context"
	"crypto/tls"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/canary"
	"github.com/paymanprime/rotation_pqc/internal/logtap"
	"github.com/paymanprime/rotation_pqc/internal/rollout"
)

// tail returns the lines appended to a file since the last call.
type tail struct {
	path string
	off  int
}

func (t *tail) next() []string {
	b, _ := os.ReadFile(t.path)
	s := string(b[t.off:])
	t.off = len(b)
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// TestCanaryOnNginx runs the whole loop on real servers: two nginx
// instances (control and canary), mixed client traffic, the log taps, the
// controller and the rollout plan. A harmful change (the canary drops
// P-256) is rolled back; a harmless one (it adds P-384) is not.
func TestCanaryOnNginx(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil || os.Geteuid() != 0 {
		t.Skip("needs nginx and root")
	}
	p := pki(t)
	f, _ := logtap.CompileFormat(tapFormat)
	get := func(addr, ua string, curves []tls.CurveID) {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p.Roots, ServerName: name, CurvePreferences: curves}}}
		req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
		req.Host = name
		req.Header.Set("User-Agent", ua)
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
		}
		c.CloseIdleConnections()
	}
	run := func(canaryCurves string) (canary.Decision, *rollout.Plan, int) {
		ctl, ca, ce, cs, err := NginxLogged(context.Background(), bin, p, "X25519:prime256v1", tapFormat)
		if err != nil {
			t.Fatal(err)
		}
		defer cs()
		can, ka, ke, ks, err := NginxLogged(context.Background(), bin, p, canaryCurves, tapFormat)
		if err != nil {
			t.Fatal(err)
		}
		defer ks()
		ctlA, ctlE, canA, canE := &tail{path: ca}, &tail{path: ce}, &tail{path: ka}, &tail{path: ke}
		c := canary.New(canary.Default(), 4)
		plan := &rollout.Plan{Steps: []rollout.Step{{Name: "web-1 of pool web", Share: "1 of 8 hosts"}, {Name: "pool web", Share: "8 hosts"}}}
		var d canary.Decision
		w := 0
		for w = 1; w <= 12; w++ {
			// One window: the same client mix against each arm.
			for _, addr := range []string{ctl, can} {
				for i := 0; i < 6; i++ {
					get(addr, "Go-http-client/1.1", nil)
					get(addr, "curl/8.5.0", []tls.CurveID{tls.CurveP256})
				}
			}
			time.Sleep(150 * time.Millisecond)
			tc, _ := logtap.NginxAccess(f, canA.next(), logtap.DefaultClassifier)
			logtap.NginxErrors(canE.next(), tc)
			tb, _ := logtap.NginxAccess(f, ctlA.next(), logtap.DefaultClassifier)
			logtap.NginxErrors(ctlE.next(), tb)
			d = c.Observe(rollout.Windows(tc, tb)...)
			plan.Apply(d)
			if d.Action != canary.Continue {
				break
			}
		}
		return d, plan, w
	}
	bad, badPlan, wb := run("X25519")
	t.Logf("canary drops P-256: window %d, %s; plan: %v", wb, bad.Reason, badPlan.Log)
	if bad.Action != canary.Rollback || badPlan.State != rollout.RolledBack {
		t.Fatalf("harmful change not rolled back: %+v", bad)
	}
	good, goodPlan, wg := run("X25519:prime256v1:secp384r1")
	t.Logf("canary adds P-384: after %d windows %s (llr %.2f); plan state %s", wg-1, good.Action, good.LLR, goodPlan.State)
	if good.Action == canary.Rollback {
		t.Fatalf("harmless change rolled back: %s", good.Reason)
	}
}
