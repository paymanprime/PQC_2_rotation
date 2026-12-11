package platform

import (
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/labruns"
)

// TestLabForRehearsalAndV4: a run stands behind its template for a month
// and a few days, then the template is withheld until the next rehearsal;
// a V4 failure is shown, names the peer, and withholds nothing.
func TestLabForRehearsalAndV4(t *testing.T) {
	fresh := sealedRun("run-a", "kex/nginx@1", "openssl 3.5", true)
	v4 := sealedRun("run-b", "kex/nginx@1", "openssl 3.6", true)
	for i, pr := range v4.Properties {
		if pr.Name == "V4" {
			v4.Properties[i].Pass, v4.Properties[i].Failures = false, []string{"sdk-wrapper: under \"strip hybrid\" connected with X25519"}
		}
	}
	v4.Seal()
	reg, err := labruns.New([]labruns.Run{fresh, v4})
	if err != nil {
		t.Fatal(err)
	}
	now := fresh.Finished.Add(7 * 24 * time.Hour)
	p := &Platform{Labs: reg, Now: func() time.Time { return now }}
	if _, id, ok := p.labFor("kex/nginx@1", "openssl 3.5"); !ok || id != "run-a" {
		t.Fatalf("fresh run: %s %v", id, ok)
	}
	rs, _, ok := p.labFor("kex/nginx@1", "openssl 3.6")
	var adv bool
	for _, r := range rs {
		adv = adv || r.Advisory && !r.Pass && strings.Contains(r.Detail, "sdk-wrapper")
	}
	if !ok || !adv {
		t.Fatalf("V4 failure: ok=%v %+v", ok, rs)
	}
	now = fresh.Finished.Add(labruns.MaxAge + time.Hour)
	rs, _, ok = p.labFor("kex/nginx@1", "openssl 3.5")
	if ok || !strings.Contains(rs[len(rs)-1].Detail, "month's rehearsal") {
		t.Fatalf("stale run: ok=%v %+v", ok, rs[len(rs)-1])
	}
}
