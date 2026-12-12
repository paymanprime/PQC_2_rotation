package platform

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/auditlog"
	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/awssig"
	"github.com/paymanprime/rotation_pqc/internal/cmk"
	"github.com/paymanprime/rotation_pqc/internal/datakeys"
	"github.com/paymanprime/rotation_pqc/internal/fakegh"
	"github.com/paymanprime/rotation_pqc/internal/ghapp"
	"github.com/paymanprime/rotation_pqc/internal/pqhpke"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

// actions lists a tenant's audit actions in order.
func actions(t *testing.T, db *store.DB, tenant string) []string {
	es, _, err := db.AuditPage(context.Background(), tenant, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Action)
	}
	return out
}

func count(xs []string, x string) int {
	n := 0
	for _, y := range xs {
		if y == x {
			n++
		}
	}
	return n
}

// ssoBoard is the setup of TestSingleSignOn: acme with an identity
// provider, and alice signed in through GitHub.
func ssoBoard(t *testing.T) (*env, *idp, *http.Client, string, string) {
	e := setup(t)
	ctx := context.Background()
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	ta, _ := e.db.InstallationTenant(ctx, 7)
	e.p.Seal = testKeys(t)
	p := newIdP(t)
	board := &Board{P: e.p, Key: []byte("session-key-0123456789"), Lifetime: 24 * time.Hour, SSOHTTP: p.ts.Client(),
		OAuth: ghapp.OAuth{ClientID: "Iv1.test", ClientSecret: "shh", WebBase: e.gh.TS.URL, APIBase: e.gh.TS.URL, HTTP: e.gh.TS.Client()}}
	e.srv.Config.Handler = board.Routes([][]byte{e.secret})
	board.BaseURL = e.srv.URL
	alice, resp := e.signIn(501)
	resp.Body.Close()
	_, page := get(t, alice, e.srv.URL+"/t/"+ta+"/access")
	csrf := csrfOf(t, page)
	if code, _, _ := post(t, alice, e.srv.URL+"/t/"+ta+"/access/sso", url.Values{"csrf": {csrf}, "issuer": {p.ts.URL},
		"client_id": {p.client}, "client_secret": {p.secret}, "domains": {"acme.example"}}); code != 200 {
		t.Fatalf("set provider: %d", code)
	}
	return e, p, alice, ta, csrf
}

func scimCall(t *testing.T, base, tok, method, path, body string) (int, map[string]any) {
	req, _ := http.NewRequest(method, base+"/scim/v2"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/scim+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

type apiPage struct {
	Events     []json.RawMessage `json:"events"`
	NextCursor string            `json:"next_cursor"`
	More       bool              `json:"more"`
	HeadSeq    int               `json:"head_seq"`
}

func auditAPI(t *testing.T, base, tok, query string) (int, apiPage) {
	req, _ := http.NewRequest("GET", base+"/api/v1/audit/events"+query, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var p apiPage
	json.NewDecoder(resp.Body).Decode(&p)
	return resp.StatusCode, p
}

var (
	reSCIMToken = regexp.MustCompile(`<pre>(scim_[0-9a-f]+)</pre>`)
	reAPIToken  = regexp.MustCompile(`<pre>(apt_[0-9a-f]+)</pre>`)
)

// TestSCIMOnBoard is S6.5 end to end: an organisation turns SCIM on; only
// people its directory provisions sign in through its provider, the
// members group decides the role, and deactivating someone ends their
// session and revokes their API token at once. Every step is in the
// tenant's audit log.
func TestSCIMOnBoard(t *testing.T) {
	e, p, alice, ta, csrf := ssoBoard(t)
	ctx := context.Background()
	base := e.srv.URL

	// SCIM needs an identity provider; acme has one.
	code, _, body := post(t, alice, base+"/t/"+ta+"/access/scim", url.Values{"csrf": {csrf}, "member_group": {"Autopilot members"}})
	m := reSCIMToken.FindStringSubmatch(body)
	if code != 200 || m == nil || !strings.Contains(body, base+"/scim/v2") {
		t.Fatalf("turn on SCIM: %d\n%s", code, body)
	}
	tok := m[1]

	// Before the directory provisions anyone, nobody signs in through the provider.
	if _, code := p.signIn(t, base, ta, "dana@acme.example"); code != 403 {
		t.Fatalf("an unprovisioned person signed in: %d", code)
	}
	user := func(name string) string {
		code, u := scimCall(t, base, tok, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"`+name+
			`","active":true,"emails":[{"value":"`+name+`","primary":true}]}`)
		if code != 201 {
			t.Fatalf("provision %s: %d %v", name, code, u)
		}
		return u["id"].(string)
	}
	dana, _ := user("dana@acme.example"), user("erin@acme.example")
	if code, g := scimCall(t, base, tok, "POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Autopilot members","members":[{"value":"`+dana+`"}]}`); code != 201 {
		t.Fatalf("group: %d %v", code, g)
	}
	if code, _ := scimCall(t, base, "scim_"+strings.Repeat("0", 64), "GET", "/Users", ""); code != 401 {
		t.Fatalf("a wrong token: %d", code)
	}

	// The members group decides the role.
	danaB, code := p.signIn(t, base, ta, "dana@acme.example")
	if code != 200 {
		t.Fatalf("dana: %d", code)
	}
	if _, page := get(t, danaB, base+"/t/"+ta+"/"); strings.Contains(page, "(viewer)") {
		t.Fatal("a member of the members group is a viewer")
	}
	erinB, _ := p.signIn(t, base, ta, "erin@acme.example")
	if _, page := get(t, erinB, base+"/t/"+ta+"/"); !strings.Contains(page, "erin@acme.example (viewer)") {
		t.Fatal("erin is not a viewer")
	}
	// Roles are not edited on the board while the directory manages them.
	_, page := get(t, danaB, base+"/t/"+ta+"/access")
	if strings.Contains(page, "Make viewer") || !strings.Contains(page, "set by your directory") || !strings.Contains(page, "1 active of 2") && !strings.Contains(page, "2 active of 2") {
		t.Fatalf("access page under SCIM:\n%s", page)
	}
	dcsrf := csrfOf(t, page)
	if code, _, _ := post(t, danaB, base+"/t/"+ta+"/access/role", url.Values{"csrf": {dcsrf}, "issuer": {p.ts.URL},
		"subject": {"sub-erin@acme.example"}, "role": {"member"}}); code != 400 {
		t.Fatalf("role edited under SCIM: %d", code)
	}

	// Dana makes an API token; it reads the log.
	code, _, body = post(t, danaB, base+"/t/"+ta+"/audit/tokens", url.Values{"csrf": {dcsrf}, "name": {"SIEM collector"}})
	am := reAPIToken.FindStringSubmatch(body)
	if code != 200 || am == nil {
		t.Fatalf("API token: %d\n%s", code, body)
	}
	if code, pg := auditAPI(t, base, am[1], ""); code != 200 || len(pg.Events) == 0 {
		t.Fatalf("API: %d", code)
	}

	// The directory deactivates dana: her open session ends at its next
	// request, and her token stops working.
	if code, u := scimCall(t, base, tok, "PATCH", "/Users/"+dana, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":false}}]}`); code != 200 || u["active"] != false {
		t.Fatalf("deactivate: %d %v", code, u)
	}
	noFollow := &http.Client{Jar: danaB.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(base + "/t/" + ta + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/sso/"+ta+"/login" {
		t.Fatalf("deactivated session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, code := p.signIn(t, base, ta, "dana@acme.example"); code != 403 {
		t.Fatalf("a deactivated person signed in again: %d", code)
	}
	if code, _ := auditAPI(t, base, am[1], ""); code != 401 {
		t.Fatalf("a deactivated person's token: %d", code)
	}
	if _, page := get(t, alice, base+"/t/"+ta+"/access"); !regexp.MustCompile(`dana@acme\.example<div[^>]*>.*?</div></td><td><span class="b bad">no access</span>`).MatchString(page) ||
		!regexp.MustCompile(`erin@acme\.example<div[^>]*>.*?</div></td><td><span class="b plain">viewer</span>`).MatchString(page) {
		t.Fatal("the Access page does not show the roles the directory gives")
	}
	// Reactivated, she is back with the same role.
	scimCall(t, base, tok, "PATCH", "/Users/"+dana, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`)
	if _, code := p.signIn(t, base, ta, "dana@acme.example"); code != 200 {
		t.Fatalf("reactivated: %d", code)
	}

	// Revoking the SCIM tokens stops the directory, not the people in it.
	if code, _, _ := post(t, alice, base+"/t/"+ta+"/access/scim/revoke", url.Values{"csrf": {csrf}}); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := scimCall(t, base, tok, "GET", "/Users", ""); code != 401 {
		t.Fatalf("a revoked SCIM token: %d", code)
	}

	got := actions(t, e.db, ta)
	for want, n := range map[string]int{"scim.user_created": 2, "scim.user_deactivated": 1, "scim.user_reactivated": 1, "auth.session_ended": 1,
		"member.role_changed": 1, "auth.signin_failed": 2} {
		if count(got, want) != n {
			t.Errorf("%s recorded %d times, want %d", want, count(got, want), n)
		}
	}
	if count(got, "auth.signin") < 4 {
		t.Errorf("sign-ins: %v", got)
	}
	t.Logf("audit log after the SCIM walk-through (%d events): %v", len(got), got)
	_ = ctx
}

type memBuckets struct {
	mu     sync.Mutex
	objs   map[string][]byte
	owners map[string]string
	refuse bool
}

func (m *memBuckets) Put(_ context.Context, region, bucket, key string, body []byte, owner string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refuse {
		return errors.New("s3 PUT: 403 AccessDenied")
	}
	if m.objs == nil {
		m.objs, m.owners = map[string][]byte{}, map[string]string{}
	}
	k := region + "/" + bucket + "/" + key
	m.objs[k] = append([]byte(nil), body...)
	m.owners[k] = owner
	return nil
}

func (m *memBuckets) keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ks []string
	for k := range m.objs {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// TestAuditLogOnBoard is S6.6: board actions and sign-ins are recorded;
// the API pages by position, so an event appended mid-way is read once;
// malformed and out-of-range cursors are refused; a token reads only its
// own tenant; encrypted exports open with the customer's key alone; and
// the day's signed evidence head covers the audit head.
func TestAuditLogOnBoard(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	e.hook("installation", "d-2", installation(8, "globex", 80, "web"))
	ta, _ := e.db.InstallationTenant(ctx, 7)
	tb, _ := e.db.InstallationTenant(ctx, 8)
	base := e.srv.URL
	alice, resp := e.signIn(501)
	resp.Body.Close()
	_, page := get(t, alice, base+"/t/"+ta+"/runners")
	csrf := csrfOf(t, page)
	post(t, alice, base+"/t/"+ta+"/runners/token", url.Values{"csrf": {csrf}})
	post(t, alice, base+"/t/"+ta+"/planner", url.Values{"csrf": {csrf}, "enabled": {"on"}, "consent": {"yes"}})
	got := actions(t, e.db, ta)
	if len(got) < 3 || got[0] != "auth.signin" || !slices.Contains(got, "settings.changed") {
		t.Fatalf("board actions: %v", got)
	}
	es, _, _ := e.db.AuditPage(ctx, ta, 0, 1)
	if !strings.Contains(string(es[0].Line), `"ip":"127.0.0.1"`) || !strings.Contains(string(es[0].Line), `"id":"alice"`) {
		t.Fatalf("sign-in record: %s", es[0].Line)
	}
	for i := len(got); i < 250; i++ {
		e.p.audit(ctx, ta, "worker", "change.opened", fmt.Sprintf("change:%d", i), nil)
	}

	// The audit page and a token.
	code, page := get(t, alice, base+"/t/"+ta+"/audit")
	if code != 200 || !strings.Contains(page, "change.opened") || !strings.Contains(page, ">250<") {
		t.Fatalf("audit page: %d", code)
	}
	_, _, body := post(t, alice, base+"/t/"+ta+"/audit/tokens", url.Values{"csrf": {csrf}, "name": {"SIEM"}})
	tok := reAPIToken.FindStringSubmatch(body)[1]
	h0, _, _ := e.db.AuditHead(ctx, ta) // 250, and the token's own record

	// Paging by position, in pages of 40, with one event appended while paging.
	var seqs []int
	cursor := "v1.0"
	for i := 0; ; i++ {
		code, pg := auditAPI(t, base, tok, "?cursor="+cursor+"&limit=40")
		if code != 200 {
			t.Fatalf("page %d: %d", i, code)
		}
		for _, raw := range pg.Events {
			var rec struct {
				Seq    int
				Tenant string
			}
			json.Unmarshal(raw, &rec)
			if rec.Tenant != ta {
				t.Fatal("another tenant's event")
			}
			seqs = append(seqs, rec.Seq)
		}
		cursor = pg.NextCursor
		if i == 2 {
			e.p.audit(ctx, ta, "alice", "settings.changed", "appended while paging", nil)
		}
		if !pg.More {
			break
		}
	}
	if len(seqs) != h0+1 {
		t.Fatalf("read %d events, want %d", len(seqs), h0+1)
	}
	for i, s := range seqs {
		if s != i+1 {
			t.Fatalf("event %d has seq %d", i, s)
		}
	}
	// Bad requests.
	for q, want := range map[string]int{"?cursor=v1.x": 400, "?cursor=v2.3": 400, "?cursor=v1.-1": 400, "?cursor=v1.007": 400,
		"?cursor=v1.9999": 400, "?limit=0": 400, "?limit=1001": 400, fmt.Sprintf("?cursor=v1.%d", h0+1): 200, fmt.Sprintf("?cursor=v1.%d", h0+2): 400} {
		if code, _ := auditAPI(t, base, tok, q); code != want {
			t.Errorf("%s: %d, want %d", q, code, want)
		}
	}
	if code, _ := auditAPI(t, base, "", ""); code != 401 {
		t.Error("no token")
	}
	if code, _ := auditAPI(t, base, "apt_"+strings.Repeat("0", 64), ""); code != 401 {
		t.Error("unknown token")
	}
	// Another tenant's token reads only that tenant.
	e.p.audit(ctx, tb, "bob", "settings.changed", "globex", nil)
	_, otok, _ := e.db.CreateAPIToken(ctx, tb, "globex SIEM", "audit:read", "bob", e.p.now())
	if _, pg := auditAPI(t, base, otok, ""); pg.HeadSeq != 2 || len(pg.Events) != 2 {
		t.Fatalf("globex reads %d events (head %d)", len(pg.Events), pg.HeadSeq)
	}
	// A revoked token stops.
	toks, _ := e.db.APITokens(ctx, ta)
	post(t, alice, base+"/t/"+ta+"/audit/tokens/"+toks[0].ID+"/revoke", url.Values{"csrf": {csrf}})
	if code, _ := auditAPI(t, base, tok, ""); code != 401 {
		t.Fatalf("revoked token: %d", code)
	}

	// Encrypted exports, to the customer's key given as an age recipient.
	key, _ := pqhpke.GenerateKey()
	recip := datakeys.Bech32Encode("age1pq", key.PublicKey())
	bad := map[string]url.Values{
		"classical age key": {"public_key": {"age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"}},
		"random bytes":      {"public_key": {base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 1216))}},
		"dotted bucket":     {"bucket": {"acme.logs"}},
		"short account":     {"account": {"1234"}},
	}
	for name, v := range bad {
		f := url.Values{"csrf": {csrf}, "bucket": {"acme-security-logs"}, "region": {"us-east-1"}, "account": {"111122223333"}, "public_key": {recip}}
		for k, x := range v {
			f[k] = x
		}
		if code, _, _ := post(t, alice, base+"/t/"+ta+"/audit/export", f); code != 400 {
			t.Errorf("%s accepted: %d", name, code)
		}
	}
	if code, _, _ := post(t, alice, base+"/t/"+ta+"/audit/export", url.Values{"csrf": {csrf}, "bucket": {"acme-security-logs"}, "region": {"us-east-1"},
		"account": {"111122223333"}, "public_key": {recip}}); code != 200 {
		t.Fatalf("export settings: %d", code)
	}
	buckets := &memBuckets{}
	e.p.Buckets = buckets
	e.runKinds("audit.export")
	ks := buckets.keys()
	head, _, _ := e.db.AuditHead(ctx, ta)
	opened := 0
	for _, k := range ks {
		if !strings.HasSuffix(k, ".json") {
			continue
		}
		if buckets.owners[k] != "111122223333" || !strings.HasPrefix(k, "us-east-1/acme-security-logs/autopilot-audit/"+ta+"/") {
			t.Fatalf("object %s for owner %s", k, buckets.owners[k])
		}
		var man auditlog.Manifest
		json.Unmarshal(buckets.objs[k], &man)
		lines, err := auditlog.Open(key.Seed(), man, buckets.objs[strings.TrimSuffix(k, ".json")+".hpke"])
		if err != nil {
			t.Fatalf("open %s: %v", k, err)
		}
		if man.From != opened+1 {
			t.Fatalf("batch %s starts at %d after %d", k, man.From, opened)
		}
		opened = man.To
		if len(lines) != man.To-man.From+1 {
			t.Fatal("line count")
		}
	}
	if opened != head-1 && opened != head {
		// The export's own export.created/settings.changed events come after the range it read.
		t.Fatalf("exported up to %d of %d", opened, head)
	}
	// The next hour's run is queued, once.
	var queued int
	e.pg.Owner.QueryRow(`SELECT count(*) FROM job WHERE kind = 'audit.export' AND tenant_id = $1 AND done_at IS NULL AND run_after > now()`, ta).Scan(&queued)
	if queued != 1 {
		t.Fatalf("%d hourly runs queued", queued)
	}
	// Another key cannot open a batch.
	other, _ := pqhpke.GenerateKey()
	var man auditlog.Manifest
	json.Unmarshal(buckets.objs[ks[1]], &man)
	if _, err := auditlog.Open(other.Seed(), man, buckets.objs[ks[0]]); err == nil {
		t.Fatal("another key opened an export")
	}
	// "Export now" writes only what is new; a refusing bucket is retried.
	before := len(ks)
	buckets.refuse = true
	_, page = get(t, alice, base+"/t/"+ta+"/audit")
	post(t, alice, base+"/t/"+ta+"/audit/export/now", url.Values{"csrf": {csrf}})
	e.runKinds("audit.export")
	buckets.refuse = false
	if len(buckets.keys()) != before {
		t.Fatal("written to a refusing bucket")
	}
	e.pg.Owner.Exec(`UPDATE job SET run_after = now() WHERE kind = 'audit.export' AND done_at IS NULL AND key LIKE '%/now/%'`)
	e.runKinds("audit.export")
	if len(buckets.keys()) != before+2 {
		t.Fatalf("after the retry: %d objects, want %d", len(buckets.keys()), before+2)
	}

	// The day's signed head covers the audit head.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mlKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	e.aws.ECKeys["arn:aws:kms:us-east-1:111122223333:key/p384"] = ecKey
	e.aws.MLDSAKeys["arn:aws:kms:us-east-1:111122223333:key/mldsa"] = mlKey
	ec, _ := awsconn.KMSCASigner(ctx, e.p.AWS, "us-east-1", "arn:aws:kms:us-east-1:111122223333:key/p384")
	ml, _ := awsconn.KMSCASigner(ctx, e.p.AWS, "us-east-1", "arn:aws:kms:us-east-1:111122223333:key/mldsa")
	mls := ml.(awsconn.KMSMLDSA)
	e.p.Heads = &HeadSigner{P384: ec, MLDSA: mls, MLDSAPub: mls.Pub, P384Key: "arn:p384", MLDSAKey: "arn:mldsa"}
	ah, ahash, _ := e.db.AuditHead(ctx, ta)
	if _, err := e.p.SignHead(ctx, ta); err != nil {
		t.Fatal(err)
	}
	recs, _ := e.db.EvidenceWhere(ctx, ta, "audit/", "")
	if len(recs) != 1 || !strings.Contains(string(recs[0].Line), hex.EncodeToString(ahash[:])) || !strings.Contains(string(recs[0].Line), fmt.Sprintf(`"seq":%d`, ah)) {
		t.Fatalf("audit head in the evidence chain: %d records", len(recs))
	}
	t.Logf("%d events; %d export objects; audit head %d anchored in evidence record %d", ah, len(buckets.keys()), ah, recs[0].Seq)
}

// TestS3CustomerBucketsOwner: the PUT names the account that must own the
// bucket, inside the signature, so a bucket name someone else holds is
// refused by S3 rather than written to.
func TestS3CustomerBucketsOwner(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		io.Copy(io.Discard, r.Body)
	}))
	defer srv.Close()
	b := S3CustomerBuckets{Creds: awssig.Static(awssig.Credentials{AccessKeyID: "AKID", SecretAccessKey: "s"}), HTTP: srv.Client(),
		Endpoint: func(region, bucket string) string { return srv.URL + "/" + region + "/" + bucket }}
	if err := b.Put(context.Background(), "eu-west-1", "acme-logs", "autopilot-audit/t/1-2.hpke", []byte("x"), "111122223333"); err != nil {
		t.Fatal(err)
	}
	if got.Header.Get("X-Amz-Expected-Bucket-Owner") != "111122223333" || !strings.Contains(got.Header.Get("Authorization"), "x-amz-expected-bucket-owner") ||
		!strings.Contains(got.Header.Get("Authorization"), "/eu-west-1/s3/") {
		t.Fatalf("headers: %v", got.Header)
	}
}

// TestCustomerManagedKey is S6.7 on the platform: a tenant names its own
// KMS key; kept objects are sealed under it through the real KMS adapter;
// disabling the key fails closed after the cache window, once, with the
// board saying why; re-enabling restores access with nothing lost; another
// tenant's context fails at the key policy; and a key change moves every
// object, so the old key can be disabled.
func TestCustomerManagedKey(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	clk := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	e.p.Now = func() time.Time { return clk }
	inner := &MemBlobs{}
	e.p.Blobs = &CMKBlobs{Inner: inner, P: e.p}
	e.p.Keyring = e.p.NewKeyring(AWSKMS{C: e.p.AWS})
	e.hook("installation", "d-1", installation(7, "acme", 70, "infra"))
	e.hook("installation", "d-2", installation(8, "globex", 80, "web"))
	e.drain()
	ta, _ := e.db.InstallationTenant(ctx, 7)
	tb, _ := e.db.InstallationTenant(ctx, 8)
	idsA, _ := e.db.ChangeIDs(ctx, ta)
	idsB, _ := e.db.ChangeIDs(ctx, tb)
	if len(idsA) == 0 || len(idsB) == 0 {
		t.Fatalf("changes: %d and %d", len(idsA), len(idsB))
	}
	plainA := map[string][]byte{}
	for _, id := range idsA {
		if b, err := inner.Get(ctx, ta+"/"+id); err == nil {
			plainA[id] = b
		}
	}
	if len(plainA) == 0 {
		t.Fatal("no kept objects before the key")
	}

	k1 := "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	k2 := "arn:aws:kms:us-east-1:111122223333:key/5678abcd-12ab-34cd-56ef-1234567890ab"
	key1 := e.aws.NewCustomerKey(k1, ta)
	e.aws.NewCustomerKey(k2, ta)
	alice, resp := e.signIn(501)
	resp.Body.Close()
	_, page := get(t, alice, e.srv.URL+"/t/"+ta+"/audit")
	csrf := csrfOf(t, page)
	if code, _, _ := post(t, alice, e.srv.URL+"/t/"+ta+"/audit/key", url.Values{"csrf": {csrf}, "key_arn": {"arn:aws:kms:us-east-1:111122223333:alias/autopilot"}}); code != 400 {
		t.Fatalf("an alias was accepted: %d", code)
	}
	if code, _, _ := post(t, alice, e.srv.URL+"/t/"+ta+"/audit/key", url.Values{"csrf": {csrf}, "key_arn": {k1}}); code != 200 {
		t.Fatalf("set key: %d", code)
	}
	e.runKinds("cmk.rewrap")
	for id, pt := range plainA {
		raw, _ := inner.Get(ctx, ta+"/"+id)
		if !bytes.HasPrefix(raw, cmkMagic) || bytes.Contains(raw, pt[:min(64, len(pt))]) {
			t.Fatalf("object %s is not sealed", id)
		}
		got, err := e.p.Blobs.Get(ctx, ta+"/"+id)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("object %s does not open: %v", id, err)
		}
	}
	for _, id := range idsB {
		if raw, err := inner.Get(ctx, tb+"/"+id); err == nil && bytes.HasPrefix(raw, cmkMagic) {
			t.Fatal("a tenant without a key had its objects sealed")
		}
	}
	calls := key1.Uses
	if calls > 3 {
		t.Fatalf("%d KMS calls to seal %d objects", calls, len(plainA))
	}

	// The customer disables the key: reads go on within the cache window,
	// then fail closed; nothing is written in the clear meanwhile.
	var someID string
	for id := range plainA {
		someID = id
		break
	}
	key1.Disabled = true
	clk = clk.Add(4 * time.Minute)
	if _, err := e.p.Blobs.Get(ctx, ta+"/"+someID); err != nil {
		t.Fatalf("within the window: %v", err)
	}
	clk = clk.Add(2 * time.Minute)
	for i := 0; i < 3; i++ {
		if _, err := e.p.Blobs.Get(ctx, ta+"/"+someID); !errors.Is(err, cmk.ErrUnavailable) {
			t.Fatalf("after the window: %v", err)
		}
	}
	before, _ := inner.Get(ctx, ta+"/"+someID)
	if err := e.p.Blobs.Put(ctx, ta+"/"+someID, []byte("new plan")); !errors.Is(err, cmk.ErrUnavailable) {
		t.Fatalf("write under a disabled key: %v", err)
	}
	if after, _ := inner.Get(ctx, ta+"/"+someID); !bytes.Equal(before, after) {
		t.Fatal("an object was overwritten while the key was unavailable")
	}
	if c, _ := e.db.CMK(ctx, ta); c.State != "unavailable" {
		t.Fatalf("state %q", c.State)
	}
	_, page = get(t, alice, e.srv.URL+"/t/"+ta+"/")
	if !strings.Contains(page, "Your encryption key is unavailable") {
		t.Fatal("the board does not say why")
	}
	if _, page := get(t, alice, e.srv.URL+"/t/"+tb+"/"); strings.Contains(page, "encryption key") {
		t.Fatal("another tenant sees the banner")
	}

	// The customer re-enables it: access returns, nothing lost, told once.
	key1.Disabled = false
	if got, err := e.p.Blobs.Get(ctx, ta+"/"+someID); err != nil || !bytes.Equal(got, plainA[someID]) {
		t.Fatalf("after re-enabling: %v", err)
	}
	if c, _ := e.db.CMK(ctx, ta); c.State != "ok" {
		t.Fatalf("state %q", c.State)
	}
	if _, page := get(t, alice, e.srv.URL+"/t/"+ta+"/"); strings.Contains(page, "Your encryption key is unavailable") {
		t.Fatal("the banner stayed")
	}
	// A policy edit behaves like disabling.
	key1.Denied = true
	clk = clk.Add(6 * time.Minute)
	if _, err := e.p.Blobs.Get(ctx, ta+"/"+someID); !errors.Is(err, cmk.ErrUnavailable) {
		t.Fatalf("policy removal: %v", err)
	}
	key1.Denied = false
	clk = clk.Add(6 * time.Minute)
	if _, err := e.p.Blobs.Get(ctx, ta+"/"+someID); err != nil {
		t.Fatalf("policy restored: %v", err)
	}
	// Another tenant's request to this key fails at the key policy.
	if _, err := e.p.Keyring.Seal(ctx, cmk.Tenant{ID: tb, KeyARN: k1}, CMKPurpose, tb+"/x", []byte("x")); !errors.Is(err, cmk.ErrUnavailable) {
		t.Fatalf("another tenant used the key: %v", err)
	}

	// Moving to a new key re-encrypts every object; the old key can go.
	post(t, alice, e.srv.URL+"/t/"+ta+"/audit/key", url.Values{"csrf": {csrf}, "key_arn": {k2}})
	e.runKinds("cmk.rewrap")
	key1.Disabled = true
	clk = clk.Add(6 * time.Minute)
	for id, pt := range plainA {
		got, err := e.p.Blobs.Get(ctx, ta+"/"+id)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("after the move, object %s: %v", id, err)
		}
	}
	got := actions(t, e.db, ta)
	for want, n := range map[string]int{"cmk.key_configured": 2, "cmk.key_unavailable": 2, "cmk.key_restored": 2} {
		if count(got, want) != n {
			t.Errorf("%s recorded %d times, want %d (%v)", want, count(got, want), n, got)
		}
	}
	var trail []string
	for _, c := range e.aws.Calls {
		if strings.HasPrefix(c, "kms:GenerateDataKey") || strings.HasPrefix(c, "kms:Decrypt") {
			trail = append(trail, c)
		}
	}
	t.Logf("%d objects; %d KMS calls in all (the customer's CloudTrail); outages and recoveries recorded once each", len(plainA), len(trail))
}

// TestDataTab is S6.2 on the board: a repository with classical SOPS
// recipients, a committed classical ciphertext, a sealed secret and an RSA
// encryption key in KMS; the Data tab lists them by exposure, says the
// committed values must change, shows the SOPS order and explains why
// some are blocked.
func TestDataTab(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	perms := map[string]string{"contents": "write", "pull_requests": "write", "checks": "write", "metadata": "read"}
	e.gh.Insts[9] = &fakegh.Installation{ID: 9, Account: "initech", Repos: map[string]bool{}, Perms: perms}
	e.gh.AddRepo(9, "initech", "secrets", dataRepo(t))
	e.gh.Users[503], e.gh.UserInsts[503] = "peter", []int64{9}
	e.hook("installation", "d-9", installation(9, "initech", 90, "secrets"))
	e.drain()
	tc, _ := e.db.InstallationTenant(ctx, 9)
	fs, _ := e.db.OpenFindings(ctx, tc)
	rules := map[string]string{}
	for _, f := range fs {
		if f.Surface == "data" {
			rules[f.Rule] = f.Status
		}
	}
	for rule, status := range map[string]string{"data.sops.classical-recipients": "assisted", "data.sops.file-classical": "assisted",
		"data.sealedsecrets.rsa-oaep": "blocked", "data.kms.rsa-encryption": "assisted", "data.sops.invalid-recipient": "blocked"} {
		if rules[rule] != status {
			t.Errorf("%s: %q, want %q", rule, rules[rule], status)
		}
	}
	browser, resp := e.signIn(503)
	resp.Body.Close()
	code, page := get(t, browser, e.srv.URL+"/t/"+tc+"/data")
	for _, want := range []string{"Committed ciphertexts", "Keys used at run time", "values must change", "Moving SOPS to post-quantum recipients",
		"sops rotate", "Why some are blocked", "data.sealedsecrets.rsa-oaep", "secrets/prod/db.yaml", "aws_kms_key.envelope"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Data tab does not show %q", want)
		}
	}
	if code != 200 {
		t.Fatal(code)
	}
	t.Logf("data findings: %v", rules)

	// Step 2 of the SOPS plan: the customer generated post-quantum
	// identities; the product edits the rule, checks the edit by scanning
	// again, and proposes it as a pull request with steps 3 to 5 in it.
	var rule store.Finding
	for _, f := range fs {
		if f.Rule == "data.sops.classical-recipients" {
			rule = f
		}
	}
	csrf := csrfOf(t, page)
	if !strings.Contains(page, `action="/t/`+tc+`/data/`+rule.ID+`/sops"`) {
		t.Fatal("no step 2 form on the rule")
	}
	classic := "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
	if code, _, _ := post(t, browser, e.srv.URL+"/t/"+tc+"/data/"+rule.ID+"/sops", url.Values{"csrf": {csrf}, "recipients": {classic}}); code != 400 {
		t.Fatalf("a classical recipient was accepted for step 2: %d", code)
	}
	k1, _ := pqhpke.GenerateKey()
	k2, _ := pqhpke.GenerateKey()
	r1, r2 := datakeys.Bech32Encode("age1pq", k1.PublicKey()), datakeys.Bech32Encode("age1pq", k2.PublicKey())
	if code, _, _ := post(t, browser, e.srv.URL+"/t/"+tc+"/data/"+rule.ID+"/sops", url.Values{"csrf": {csrf}, "recipients": {r1 + "\n" + r2 + "\n"}}); code != 202 {
		t.Fatalf("step 2: %d", code)
	}
	e.runKinds("datakeys.plan")
	cs, _ := e.db.ChangeSummaries(ctx, tc)
	c, ok := cs[rule.ID]
	if !ok || c.Status != "verified" {
		recs, _ := e.db.EvidenceWhere(ctx, tc, "datakeys/", "")
		for _, r := range recs {
			t.Log(string(r.Line))
		}
		t.Fatalf("step 2 change: %+v", c)
	}
	_, page = get(t, browser, e.srv.URL+"/t/"+tc+"/data")
	if strings.Contains(page, `action="/t/`+tc+`/data/`+rule.ID+`/sops"`) || !strings.Contains(page, ">verified<") {
		t.Fatal("the Data tab does not show the prepared change")
	}
	if code, _, _ := post(t, browser, e.srv.URL+"/t/"+tc+"/c/"+c.ID+"/pr", url.Values{"csrf": {csrf}}); code != 200 {
		t.Fatalf("pull request: %d", code)
	}
	e.drain()
	repo := e.gh.Repos["initech/secrets"]
	if len(repo.PRs) != 1 {
		t.Fatalf("%d pull requests", len(repo.PRs))
	}
	pr := repo.PRs[0]
	after := repo.Flatten(repo.Ref(strings.TrimPrefix(pr.Head, "initech:")))[".sops.yaml"]
	if !strings.Contains(after, r1+","+r2) || strings.Contains(after, "path_regex: secrets/prod/.*\n    age: "+classic) {
		t.Fatalf("the pull request's .sops.yaml:\n%.600s", after)
	}
	if fs := datakeys.SOPSConfig(".sops.yaml", after); len(fs) != 1 || fs[0].Rule != "data.sops.invalid-recipient" {
		t.Fatalf("findings on the proposed file: %+v", fs)
	}
	if !strings.HasPrefix(pr.Title, "Encrypt to post-quantum recipients only") || !strings.Contains(pr.Body, "sops rotate -i secrets/prod/db.yaml") || !strings.Contains(pr.Body, "RotationCheck") {
		t.Fatalf("the pull request does not carry steps 3 to 5:\n%s", pr.Body)
	}
	t.Logf("step 2: pull request #%d %q on %s", pr.Number, pr.Title, pr.Head)
}

// dataRepo is a small repository with the data-encryption keys S6.2 finds.
func dataRepo(t *testing.T) map[string]string {
	pq, _ := pqhpke.GenerateKey()
	classic := "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
	header := "age-encryption.org/v1\n-> X25519 c29tZWFyZw\nYm9keWJvZHlib2R5Ym9keWJvZHlib2R5Ym9keWJvZHlib2R5\n--- bWFjbWFjbWFjbWFj\n\x00\x01payload"
	armored := "-----BEGIN AGE ENCRYPTED FILE-----\n" + base64.StdEncoding.EncodeToString([]byte(header)) + "\n-----END AGE ENCRYPTED FILE-----"
	blk := strings.ReplaceAll(armored, "\n", "\n            ")
	return map[string]string{
		".sops.yaml": "creation_rules:\n  - path_regex: secrets/prod/.*\n    age: " + classic + "\n  - path_regex: secrets/pq/.*\n    age: " +
			datakeys.Bech32Encode("age1pq", pq.PublicKey()) + "\n  - path_regex: secrets/typo/.*\n    age: age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n",
		"secrets/prod/db.yaml": "db_password: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\nsops:\n    age:\n        - recipient: " + classic +
			"\n          enc: |\n            " + blk + "\n    lastmodified: \"2027-01-01T00:00:00Z\"\n    mac: ENC[AES256_GCM,data:x]\n    version: 3.12.2\n",
		"k8s/sealed.yaml": "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: api-token\n  namespace: prod\nspec:\n  encryptedData:\n    token: AgBy3i4OJSWK+PiTySYZZA==\n",
		"infra/kms.tf":    "resource \"aws_kms_key\" \"envelope\" {\n  description = \"partner payloads\"\n  customer_master_key_spec = \"RSA_3072\"\n  key_usage = \"ENCRYPT_DECRYPT\"\n}\n",
		"README.md":       "secrets\n",
	}
}

// TestSameFileInTwoRepositories: two repositories of one installation with
// the same files keep two sets of findings, each with its own repository
// and branch. Before the final check a GitHub finding's identifier named
// only the file and what is in it, so the second repository's scan
// overwrote the first's findings.
func TestSameFileInTwoRepositories(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	fs := files(t, "../collect/testdata/repo", "")
	e.gh.AddRepo(7, "acme", "infra-copy", fs)
	e.hook("installation", "d-two", map[string]any{"action": "created", "installation": map[string]any{"id": 7, "account": map[string]any{"id": 70, "login": "acme"}},
		"repositories": []map[string]any{{"id": 70, "name": "infra", "full_name": "acme/infra"}, {"id": 71, "name": "infra-copy", "full_name": "acme/infra-copy"}}})
	e.drain()
	ta, _ := e.db.InstallationTenant(ctx, 7)
	open, _ := e.db.OpenFindings(ctx, ta)
	byRepo := map[int64]int{}
	fids := map[string]bool{}
	for _, f := range open {
		byRepo[f.RepoID]++
		if fids[f.FID] {
			t.Fatalf("finding identifier %s twice", f.FID)
		}
		fids[f.FID] = true
		if !strings.HasPrefix(f.FID, fmt.Sprintf("r%d-", f.RepoID)) {
			t.Fatalf("finding %s does not name its repository %d", f.FID, f.RepoID)
		}
	}
	// infra holds the collector fixture and nginx; infra-copy the fixture alone.
	if byRepo[71] == 0 || byRepo[70] < byRepo[71] {
		t.Fatalf("findings by repository: %v", byRepo)
	}
	changes, _ := e.db.ChangeSummaries(ctx, ta)
	t.Logf("findings by repository: %v; %d changes planned", byRepo, len(changes))
}
