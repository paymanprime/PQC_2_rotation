package region

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/paymanprime/rotation_pqc/internal/ghapp"
)

func TestGuard(t *testing.T) {
	d := Deployment{Here: US, Hosts: map[Region]string{US: "https://us.app.example", EU: "https://eu.app.example"}}
	served := 0
	h := d.Guard(func(r *http.Request) (Region, bool) { return Region(r.Header.Get("X-Test-Tenant-Region")), true },
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served++ }))
	for _, c := range []struct {
		method, region, accept string
		code                   int
	}{
		{"GET", "us", "", 200}, {"GET", "eu", "text/html", 307}, {"GET", "eu", "application/json", 421}, {"POST", "eu", "", 421},
	} {
		r := httptest.NewRequest(c.method, "/findings?repo=a", nil)
		r.Header.Set("X-Test-Tenant-Region", c.region)
		r.Header.Set("Accept", c.accept)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		t.Logf("%-4s tenant in %s, Accept %-16q -> %d %s", c.method, c.region, c.accept, w.Code, w.Header().Get("Location"))
		if w.Code != c.code {
			t.Errorf("%+v: %d", c, w.Code)
		}
	}
	if served != 1 {
		t.Fatalf("served %d", served)
	}
}

func TestForwarder(t *testing.T) {
	secret := []byte("webhook-secret")
	body, _ := json.Marshal(map[string]any{"action": "opened", "installation": map[string]any{"id": 4711}, "repository": map[string]any{"full_name": "eu-co/api"}})
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	var euGot []byte
	eu := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		euGot, _ = io.ReadAll(r.Body)
		if !ghapp.VerifySignature([][]byte{secret}, euGot, r.Header.Get("X-Hub-Signature-256")) {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(202)
	}))
	defer eu.Close()
	localCalls := 0
	dir := map[string]Region{"4711": EU, "1001": US}
	f := Forwarder{Deployment: Deployment{Here: US, Hosts: map[Region]string{EU: eu.URL}}, Client: eu.Client(), Path: "/",
		Dir: func(_ context.Context, inst string) (Region, error) {
			if r, ok := dir[inst]; ok {
				return r, nil
			}
			if inst == "5000" {
				return "", errors.New("connection refused")
			}
			return "", ErrUnknown
		},
		Installation: func(_ http.Header, b []byte) (string, error) {
			var ev struct {
				Installation struct{ ID int64 } `json:"installation"`
			}
			if err := json.Unmarshal(b, &ev); err != nil || ev.Installation.ID == 0 {
				return "", errors.New("none")
			}
			return strconv.FormatInt(ev.Installation.ID, 10), nil
		},
		Local: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { localCalls++; w.WriteHeader(202) })}

	send := func(b []byte, hdr map[string]string) int {
		r := httptest.NewRequest("POST", "/webhooks/github", bytes.NewReader(b))
		r.Header.Set("X-Hub-Signature-256", sig)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		return w.Code
	}
	if code := send(body, nil); code != 202 || !bytes.Equal(euGot, body) || localCalls != 0 {
		t.Fatalf("EU event: %d, forwarded identical %v, local %d", code, bytes.Equal(euGot, body), localCalls)
	}
	t.Logf("EU installation: forwarded %d bytes unchanged; EU verified the signature; US stored nothing", len(body))
	us := bytes.Replace(body, []byte("4711"), []byte("1001"), 1)
	send(us, nil)
	unknown := bytes.Replace(body, []byte("4711"), []byte("9999"), 1)
	send(unknown, nil)
	looped := send(body, map[string]string{"X-Autopilot-Forwarded-From": "eu"})
	if localCalls != 3 || looped != 202 {
		t.Fatalf("local calls %d", localCalls)
	}
	t.Logf("US installation, unknown installation and an already-forwarded event: handled locally (%d)", localCalls)

	// The directory cannot be read: never guess "here".
	if code := send(bytes.Replace(body, []byte("4711"), []byte("5000"), 1), nil); code != 503 || localCalls != 3 {
		t.Fatalf("directory down: %d, local %d", code, localCalls)
	}
	// With two regions, a new installation waits for its region.
	f.HoldUnknown = true
	if code := send(unknown, nil); code != 503 || localCalls != 3 {
		t.Fatalf("held: %d, local %d", code, localCalls)
	}
	t.Logf("directory unavailable: 503; unknown installation with two regions: 503, handled nowhere until redelivered")
}

// TestDedicatedCell: a dedicated deployment is one more cell to the guard.
func TestDedicatedCell(t *testing.T) {
	d := Deployment{Here: US, Hosts: map[Region]string{EU: "https://eu.app.example", "ded-bigco": "https://bigco.app.example"}}
	h := d.Guard(func(*http.Request) (Region, bool) { return "ded-bigco", true }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	r := httptest.NewRequest("GET", "/findings", nil)
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 421 || w.Header().Get("Location") != "https://bigco.app.example/findings" {
		t.Fatal(w.Code, w.Header().Get("Location"))
	}
}
