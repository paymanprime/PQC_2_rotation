package platform

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/datakeys"
	"github.com/paymanprime/rotation_pqc/internal/fakegh"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/pqhpke"
)

// TestBoardSnapshotsStage6 writes the Stage 6 pages as HTML for the
// screenshots in docs/stage6.md: the Data tab of a repository with
// classical SOPS recipients, the Audit page with exports, a token and a
// customer-managed key, and the Access page under SCIM.
func TestBoardSnapshotsStage6(t *testing.T) {
	dir := os.Getenv("BOARD_SNAPSHOT_DIR")
	if dir == "" {
		t.Skip("BOARD_SNAPSHOT_DIR not set")
	}
	e := setup(t)
	ctx := context.Background()
	perms := map[string]string{"contents": "write", "pull_requests": "write", "checks": "write", "metadata": "read"}
	e.gh.Insts[9] = &fakegh.Installation{ID: 9, Account: "initech", Repos: map[string]bool{}, Perms: perms}
	e.gh.AddRepo(9, "initech", "secrets", dataRepo(t))
	e.gh.Users[503], e.gh.UserInsts[503] = "peter", []int64{9}
	e.p.Now = time.Now // one clock for the board and the worker, so the log reads in order
	e.p.Seal = testKeys(t)
	e.p.Blobs = &CMKBlobs{Inner: &MemBlobs{}, P: e.p}
	e.p.Keyring = e.p.NewKeyring(AWSKMS{C: e.p.AWS})
	e.p.Buckets = &memBuckets{}
	e.hook("installation", "d-9", installation(9, "initech", 90, "secrets"))
	e.drain()
	tc, _ := e.db.InstallationTenant(ctx, 9)
	p := newIdP(t)
	board := &Board{P: e.p, Key: []byte("session-key-0123456789"), Lifetime: 8 * time.Hour, SSOHTTP: p.ts.Client(),
		OAuth: ghapp.OAuth{ClientID: "Iv1.test", ClientSecret: "shh", WebBase: e.gh.TS.URL, APIBase: e.gh.TS.URL, HTTP: e.gh.TS.Client()}}
	e.srv.Config.Handler = board.Routes([][]byte{e.secret})
	board.BaseURL = e.srv.URL
	base := e.srv.URL

	peter, resp := e.signIn(503)
	resp.Body.Close()
	_, page := get(t, peter, base+"/t/"+tc+"/access")
	csrf := csrfOf(t, page)
	post(t, peter, base+"/t/"+tc+"/access/sso", url.Values{"csrf": {csrf}, "issuer": {p.ts.URL}, "client_id": {p.client},
		"client_secret": {p.secret}, "domains": {"initech.example"}})
	_, _, body := post(t, peter, base+"/t/"+tc+"/access/scim", url.Values{"csrf": {csrf}, "member_group": {"Autopilot members"}})
	tok := reSCIMToken.FindStringSubmatch(body)[1]
	ids := map[string]string{}
	for _, name := range []string{"bill@initech.example", "milton@initech.example", "peter@initech.example", "samir@initech.example"} {
		_, u := scimCall(t, base, tok, "POST", "/Users", `{"userName":"`+name+`","active":true,"emails":[{"value":"`+name+`","primary":true}]}`)
		ids[name] = u["id"].(string)
	}
	scimCall(t, base, tok, "POST", "/Groups", `{"displayName":"Autopilot members","members":[{"value":"`+ids["peter@initech.example"]+`"},{"value":"`+ids["samir@initech.example"]+`"}]}`)
	scimCall(t, base, tok, "PATCH", "/Users/"+ids["milton@initech.example"], `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":false}}]}`)
	var samir *http.Client
	for _, who := range []string{"peter@initech.example", "samir@initech.example", "bill@initech.example"} {
		c, _ := p.signIn(t, base, tc, who)
		if who == "samir@initech.example" {
			samir = c
		}
	}
	p.signIn(t, base, tc, "milton@initech.example") // deactivated: refused and recorded
	_, page = get(t, samir, base+"/t/"+tc+"/audit")
	scsrf := csrfOf(t, page)
	post(t, samir, base+"/t/"+tc+"/audit/tokens", url.Values{"csrf": {scsrf}, "name": {"Splunk collector"}})
	key, _ := pqhpke.GenerateKey()
	post(t, samir, base+"/t/"+tc+"/audit/export", url.Values{"csrf": {scsrf}, "bucket": {"initech-security-logs"}, "region": {"us-east-1"},
		"account": {"444455556666"}, "public_key": {datakeys.Bech32Encode("age1pq", key.PublicKey())}})
	e.runKinds("audit.export")
	arn := "arn:aws:kms:us-east-1:444455556666:key/7c2e1a40-3b9d-4f5e-8a61-0d9e2f4b7a13"
	e.aws.NewCustomerKey(arn, tc)
	post(t, samir, base+"/t/"+tc+"/audit/key", url.Values{"csrf": {scsrf}, "key_arn": {arn}})
	e.runKinds("cmk.rewrap")

	host := regexp.MustCompile(regexp.QuoteMeta(base))
	save := func(c *http.Client, name, u string) {
		_, page := get(t, c, u)
		page = host.ReplaceAllString(page, "https://app.example.com")
		page = strings.ReplaceAll(page, p.ts.URL, "https://login.initech.example")
		os.WriteFile(filepath.Join(dir, name+".html"), []byte(page), 0o644)
	}
	save(samir, "stage6-board-data", base+"/t/"+tc+"/data")
	save(samir, "stage6-board-audit", base+"/t/"+tc+"/audit")
	save(samir, "stage6-board-access", base+"/t/"+tc+"/access")
}
