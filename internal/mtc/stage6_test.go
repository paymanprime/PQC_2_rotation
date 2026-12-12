package mtc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/pki"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// The draft's own examples (draft-ietf-tls-trust-anchor-ids-06).
func TestTrustAnchorIDExamples(t *testing.T) {
	id := must(ParseTAID("32473.1"))
	if hex.EncodeToString(id) != "81fd5901" || id.String() != "32473.1" {
		t.Fatalf("id %x", id)
	}
	p := must(ParsePattern("32473.{123-456}.{789-}"))
	if hex.EncodeToString(p.Binary()) != "81fd5981fd597b834886158"+"0" {
		t.Fatalf("pattern %x", p.Binary())
	}
	ex := must(base64.StdEncoding.DecodeString("ACoAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSAACAAA="))
	props, err := ParseProperties(ex)
	if err != nil {
		t.Fatal(err)
	}
	var groups []string
	for _, g := range props.Groups {
		groups = append(groups, g.String())
	}
	t.Logf("draft example: id %s, groups %v, negotiation %v", props.ID, groups, props.Negotiation)
	if props.ID.String() != "32473.1" || len(groups) != 2 || !props.Negotiation {
		t.Fatal("example decoded wrongly")
	}
	if !bytes.Equal(props.Marshal(), ex) {
		t.Fatalf("re-encoding differs:\n%x\n%x", props.Marshal(), ex)
	}
	if !p.Contains(must(ParseTAID("32473.200.800"))) || p.Contains(must(ParseTAID("32473.100.800"))) || p.Contains(must(ParseTAID("32473.200"))) {
		t.Fatal("pattern containment")
	}
	// Malformed property lists are refused.
	bad := append([]byte{}, ex...)
	bad[3] = 1 // first property's type 0 -> 1: groups would then precede... and repeat
	if _, err := ParseProperties(bad); err == nil {
		t.Fatal("unsorted or repeated properties accepted")
	}
}

// ca is a toy MTC CA with one issuance log.
type ca struct {
	id     TAID
	log    uint64
	tbs    [][]byte
	leaves []Hash
}

func tbsFor(t *testing.T, serial *big.Int, cn string) []byte {
	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2028, 3, 8, 0, 0, 0, 0, time.UTC)}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k))
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	asn1.Unmarshal(der, &outer)
	var elems []asn1.RawValue
	for rest := outer.TBS.Bytes; len(rest) > 0; {
		var e asn1.RawValue
		rest, _ = asn1.Unmarshal(rest, &e)
		elems = append(elems, e)
	}
	elems[2] = asn1.RawValue{FullBytes: must(asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: OID}))}
	var body []byte
	for _, e := range elems {
		body = append(body, e.FullBytes...)
	}
	return must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body}))
}

func assemble(tbs []byte, p Proof) []byte {
	pb := p.Marshal()
	return must(asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, pkix.AlgorithmIdentifier{Algorithm: OID}, asn1.BitString{Bytes: pb, BitLength: 8 * len(pb)}}))
}

func newCA(t *testing.T, n int) *ca {
	c := &ca{id: must(ParseTAID("32473.1")), log: 3}
	for i := 0; i < n; i++ {
		serial := new(big.Int).SetUint64(c.log<<48 | uint64(i))
		tbs := tbsFor(t, serial, "host-"+string(rune('a'+i))+".example")
		e := must(LogEntry(tbs))
		c.tbs = append(c.tbs, tbs)
		c.leaves = append(c.leaves, LeafHash(e))
	}
	return c
}

type signer struct {
	id  TAID
	key ed25519.PrivateKey
}

func (c *ca) cert(index, start, end uint64, cosigners ...signer) []byte {
	root := MTH(c.leaves[start:end])
	p := Proof{Start: start, End: end, InclusionProof: InclusionProof(c.leaves, start, end, index)}
	for _, s := range cosigners {
		p.Signatures = append(p.Signatures, Cosignature{s.id, ed25519.Sign(s.key, CosignedSubtree(s.id, c.id.Child(0, c.log), start, end, root))})
	}
	return assemble(c.tbs[index], p)
}

func TestStandaloneVerification(t *testing.T) {
	c := newCA(t, 13)
	mk := func(id string) (signer, Cosigner) {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		tid := must(ParseTAID(id))
		return signer{tid, priv}, Cosigner{tid, func(m, s []byte) bool { return ed25519.Verify(pub, m, s) }}
	}
	caS, caV := mk("32473.1.9")
	wS, wV := mk("44363.48.7")
	stranger, _ := mk("11111.1")
	trust := Trust{CA: c.id, Cosigners: []Cosigner{caV, wV}, Quorum: 2, Required: []string{"32473.1.9"}}

	good := c.cert(10, 8, 13, caS, wS, stranger)
	got, err := trust.Verify(good)
	if err != nil || got.Index != 10 || got.LogNumber != 3 {
		t.Fatalf("valid MTC refused: %v", err)
	}
	x := must(x509.ParseCertificate(good))
	t.Logf("standalone MTC: %d bytes, log %d entry %d, subtree [8,13), 3 cosignatures (one unknown, ignored); inventory says %q", len(good), got.LogNumber, got.Index, pki.CertSigAlg(x))

	// Each attack, refused.
	other := newCA(t, 13) // same serials, different subjects and keys
	swapped := assemble(other.tbs[10], must(ParseProof(func() []byte {
		var o struct {
			TBS asn1.RawValue
			Alg pkix.AlgorithmIdentifier
			Sig asn1.BitString
		}
		asn1.Unmarshal(good, &o)
		return o.Sig.Bytes
	}())))
	wrongLog := func() []byte { // cosigned for log 4, presented as log 3
		root := MTH(c.leaves[8:13])
		p := Proof{Start: 8, End: 13, InclusionProof: InclusionProof(c.leaves, 8, 13, 10)}
		for _, s := range []signer{caS, wS} {
			p.Signatures = append(p.Signatures, Cosignature{s.id, ed25519.Sign(s.key, CosignedSubtree(s.id, c.id.Child(0, 4), 8, 13, root))})
		}
		return assemble(c.tbs[10], p)
	}()
	attacks := map[string][]byte{
		"another certificate's TBS with this proof": swapped,
		"only the CA cosigned (quorum 2)":           c.cert(10, 8, 13, caS, stranger),
		"only the witness cosigned (CA required)":   c.cert(10, 8, 13, wS, stranger),
		"cosigned for another log":                  wrongLog,
		"no cosignatures":                           c.cert(10, 8, 13),
	}
	for name, der := range attacks {
		if _, err := trust.Verify(der); !errors.Is(err, ErrVerify) {
			t.Errorf("%s: accepted", name)
		}
	}
	revoked := trust
	revoked.MinIndex = map[uint64]uint64{3: 11}
	if _, err := revoked.Verify(good); !errors.Is(err, ErrVerify) {
		t.Error("revoked index accepted")
	}
	// Landmark-relative: no signatures, the relying party holds the subtree hash.
	lm := trust
	lm.Landmarks = map[string]Hash{"3/8/13": MTH(c.leaves[8:13])}
	bare := c.cert(10, 8, 13)
	if _, err := lm.Verify(bare); err != nil {
		t.Fatalf("landmark-relative refused: %v", err)
	}
	lm.Landmarks["3/8/13"] = Hash{1}
	if _, err := lm.Verify(bare); !errors.Is(err, ErrVerify) {
		t.Fatal("wrong landmark hash accepted")
	}
	t.Logf("refused: %d attacks, a revoked entry and a wrong landmark; landmark-relative certificate (%d bytes) verified with no signatures", len(attacks), len(bare))
}

func clientHello(codepoint uint16, ids ...TAID) []byte {
	var list []byte
	for _, id := range ids {
		list = append(append(list, byte(len(id))), id...)
	}
	ext := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
	ext = append(ext, list...)
	exts := binary.BigEndian.AppendUint16(nil, 0x002b) // supported_versions
	exts = binary.BigEndian.AppendUint16(exts, 3)
	exts = append(exts, 2, 0x03, 0x04)
	if ids != nil {
		exts = binary.BigEndian.AppendUint16(exts, codepoint)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(ext)))
		exts = append(exts, ext...)
	}
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                // session id
	body = append(body, 0, 2, 0x13, 0x01) // cipher suites
	body = append(body, 1, 0)             // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	return append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestACMEAndSelection(t *testing.T) {
	caID := must(ParseTAID("32473.1"))
	landmark := caID.Child(1, 3, 42)
	group := must(ParsePattern("32473.1.2.3.{42-}"))
	pemPath := func(p Properties, certs ...[]byte) []byte {
		out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: p.Marshal()})
		for _, c := range certs {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
		}
		return out
	}
	standalone, lmcert := []byte("standalone-mtc-der"), []byte("landmark-mtc-der")
	altCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != MediaTypeWithProperties {
			http.Error(w, "accept", 406)
			return
		}
		switch r.URL.Path {
		case "/cert/1":
			w.Header().Add("Link", `<`+"http://"+r.Host+`/cert/1/alt>;rel="acme-optional-alternate"`)
			w.Write(pemPath(Properties{ID: caID, Negotiation: true}, standalone))
		case "/cert/1/alt":
			altCalls++
			if altCalls == 1 {
				w.Header().Set("Retry-After", "600")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Write(pemPath(Properties{ID: landmark, Groups: []Pattern{group}, Negotiation: true}, lmcert))
		}
	}))
	defer srv.Close()
	get := func(ctx context.Context, url, accept string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		req.Header.Set("Accept", accept)
		return srv.Client().Do(req)
	}
	ctx := context.Background()
	paths, alts, err := Fetch(ctx, get, srv.URL+"/cert/1")
	if err != nil || len(paths) != 1 || len(alts) != 1 {
		t.Fatalf("order: %v %d %v", err, len(paths), alts)
	}
	var wait ErrNotYet
	if _, _, err := Fetch(ctx, get, alts[0]); !errors.As(err, &wait) || wait.After != 10*time.Minute {
		t.Fatalf("first alternate fetch: %v", err)
	}
	lmPaths, _, err := Fetch(ctx, get, alts[0])
	if err != nil || len(lmPaths) != 1 {
		t.Fatal(err)
	}
	classical := Path{Name: "classical ECDSA chain", Chain: [][]byte{[]byte("ecdsa-der")}}
	lmPaths[0].Name, paths[0].Name = "landmark-relative MTC", "standalone MTC"
	all := []Path{lmPaths[0], paths[0], classical}

	const cp = 0xff01 // placeholder until IANA assigns trust_anchors
	cases := []struct {
		client string
		hello  []byte
		want   string
	}{
		{"up to date at landmark 45 of log 3", clientHello(cp, caID.Child(2, 3, 45)), "landmark-relative MTC"},
		{"trusts the CA, landmarks stale", clientHello(cp, caID), "standalone MTC"},
		{"sends trust_anchors, knows neither", clientHello(cp, must(ParseTAID("2187.2.150"))), "classical ECDSA chain"},
		{"no trust_anchors (today's clients)", clientHello(cp), "classical ECDSA chain"},
	}
	for _, c := range cases {
		ids, present, err := RequestedTrustAnchors(c.hello, cp)
		if err != nil {
			t.Fatal(err)
		}
		if !present {
			ids = nil
		}
		got, strict, ok := Select(all, ids)
		t.Logf("%-38s -> %-22s strict=%v", c.client, got.Name, strict)
		if !ok || got.Name != c.want {
			t.Errorf("%s: got %q", c.client, got.Name)
		}
	}
}

func FuzzProperties(f *testing.F) {
	f.Add(must(base64.StdEncoding.DecodeString("ACoAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSAACAAA=")))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseProperties(b)
		if err == nil && !bytes.Equal(p.Marshal(), b) {
			t.Fatalf("accepted a non-canonical list")
		}
	})
}
