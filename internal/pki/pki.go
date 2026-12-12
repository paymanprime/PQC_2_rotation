// Package pki maps a customer's internal PKI (S4.1): who issues, who
// trusts what, how anchors are distributed, and how long certificates
// live. It reads the CA software the target customers run (AWS Private
// CA and Vault through Terraform, cert-manager issuers and certificates,
// step-ca), CA certificates in the repository, and the places trust is
// distributed (trust-manager bundles, ClusterTrustBundles, container
// images that install CA files). The output is a graph the playbook
// (playbook.go) plans against.
package pki

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/yamlite"
)

// Issuer is a CA that issues certificates, as configured.
type Issuer struct {
	ID      string        `json:"id"`
	Kind    string        `json:"kind"` // aws-private-ca, vault, cert-manager, step-ca
	File    string        `json:"file"`
	Line    int           `json:"line"`
	KeyAlg  string        `json:"key_alg"` // normalised: P-256, P-384, RSA-2048, ML-DSA-65, unknown
	Root    bool          `json:"root"`
	MaxLife time.Duration `json:"max_life,omitempty"` // longest lifetime it issues, where configured
	Note    string        `json:"note,omitempty"`
}

// Anchor is a CA certificate found in the repository.
type Anchor struct {
	SHA256   string    `json:"sha256"`
	Subject  string    `json:"subject"`
	KeyAlg   string    `json:"key_alg"`
	Self     bool      `json:"self_signed"`
	NotAfter time.Time `json:"not_after"`
	File     string    `json:"file"`
	Line     int       `json:"line"`
}

// Channel is a way anchors reach relying parties.
type Channel struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"` // trust-manager, cluster-trust-bundle, image, pem-bundle
	File    string   `json:"file"`
	Line    int      `json:"line"`
	Anchors []string `json:"anchors,omitempty"` // SHA-256 of certificates it carries, where readable
	Sources []string `json:"sources,omitempty"` // where it takes them from, where not readable
	Target  string   `json:"target,omitempty"`  // where it writes them
}

// Workload is a relying party whose TLS stack the repository reveals.
type Workload struct {
	ID      string `json:"id"`
	Runtime string `json:"runtime"` // go1.24, java21, node22, unknown
	File    string `json:"file"`
	MLDSA   string `json:"ml_dsa"` // yes, no, unknown
	Basis   string `json:"basis"`
}

type Graph struct {
	Issuers   []Issuer   `json:"issuers"`
	Anchors   []Anchor   `json:"anchors"`
	Channels  []Channel  `json:"channels"`
	Workloads []Workload `json:"workloads"`
}

func normAlg(s string) string {
	l := strings.ToLower(strings.NewReplacer("_", "-", " ", "").Replace(strings.TrimSpace(s)))
	switch {
	case strings.Contains(l, "ml-dsa-44") || l == "mldsa44":
		return "ML-DSA-44"
	case strings.Contains(l, "ml-dsa-65") || l == "mldsa65":
		return "ML-DSA-65"
	case strings.Contains(l, "ml-dsa-87") || l == "mldsa87":
		return "ML-DSA-87"
	case strings.Contains(l, "prime256v1") || strings.Contains(l, "secp256r1") || l == "ec/256" || l == "ecdsa/256" || l == "p-256":
		return "P-256"
	case strings.Contains(l, "secp384r1") || l == "ec/384" || l == "ecdsa/384" || l == "p-384":
		return "P-384"
	case strings.Contains(l, "secp521r1") || l == "ec/521" || l == "ecdsa/521":
		return "P-521"
	case strings.HasPrefix(l, "rsa-") || strings.HasPrefix(l, "rsa/"):
		return "RSA-" + strings.TrimLeft(l[3:], "-/")
	case l == "ed25519":
		return "Ed25519"
	}
	return "unknown"
}

// QuantumSafe reports whether a normalised algorithm resists a quantum attack.
func QuantumSafe(alg string) bool { return strings.HasPrefix(alg, "ML-DSA") }

var (
	reTF      = regexp.MustCompile(`(?m)^resource\s+"(aws_acmpca_certificate_authority|vault_pki_secret_backend_root_cert|vault_pki_secret_backend_intermediate_cert_request|vault_pki_secret_backend_role)"\s+"([^"]+)"\s*\{`)
	reTFAttr  = regexp.MustCompile(`(?m)^\s*(type|key_algorithm|key_type|key_bits|max_ttl|issuer_ref|backend)\s*=\s*"?([^"\n]*?)"?\s*$`)
	rePEM     = regexp.MustCompile(`(?ms)^([ \t]*)-----BEGIN CERTIFICATE-----\s*$(.*?)^[ \t]*-----END CERTIFICATE-----`)
	reCopyCA  = regexp.MustCompile(`(?mi)^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*(\S+\.(?:crt|pem))\s+(/usr/local/share/ca-certificates/\S*|/etc/pki/ca-trust/source/anchors/\S*)`)
	reFrom    = regexp.MustCompile(`(?mi)^\s*FROM\s+(\S+)`)
	reGoMod   = regexp.MustCompile(`(?m)^(?:go|toolchain go)\s*(1\.\d+)`)
	reLineOff = func(s string, off int) int { return strings.Count(s[:off], "\n") + 1 }
)

func tfBody(s string, open int) string {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[open+1 : i]
			}
		}
	}
	return s[open+1:]
}

func vaultAlg(t, bits string) string {
	switch t {
	case "ec":
		if bits == "" || bits == "0" {
			bits = "256"
		}
		return normAlg("ec/" + bits)
	case "rsa":
		if bits == "" || bits == "0" {
			bits = "2048"
		}
		return "RSA-" + bits
	}
	return normAlg(t)
}

// parseTTL reads Vault and step-ca durations: "8760h", "720h", "90d", "3600".
func parseTTL(s string) time.Duration {
	s = strings.TrimSpace(s)
	if d, err := time.ParseDuration(s); err == nil {
		return d
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if v, err := strconv.Atoi(n); err == nil {
			return time.Duration(v) * 24 * time.Hour
		}
	}
	if v, err := strconv.Atoi(s); err == nil {
		return time.Duration(v) * time.Second
	}
	return 0
}

func terraform(g *Graph, rel, src string) {
	for _, m := range reTF.FindAllStringSubmatchIndex(src, -1) {
		typ, name := src[m[2]:m[3]], src[m[4]:m[5]]
		body := tfBody(src, m[1]-1)
		a := map[string]string{}
		for _, am := range reTFAttr.FindAllStringSubmatch(body, -1) {
			if _, seen := a[am[1]]; !seen {
				a[am[1]] = strings.TrimSpace(am[2])
			}
		}
		is := Issuer{ID: typ + "." + name, File: rel, Line: reLineOff(src, m[0])}
		switch typ {
		case "aws_acmpca_certificate_authority":
			is.Kind, is.KeyAlg, is.Root = "aws-private-ca", normAlg(a["key_algorithm"]), a["type"] == "ROOT"
		case "vault_pki_secret_backend_root_cert":
			is.Kind, is.KeyAlg, is.Root = "vault", vaultAlg(a["key_type"], a["key_bits"]), true
		case "vault_pki_secret_backend_intermediate_cert_request":
			is.Kind, is.KeyAlg = "vault", vaultAlg(a["key_type"], a["key_bits"])
		case "vault_pki_secret_backend_role":
			is.Kind, is.KeyAlg, is.MaxLife = "vault-role", "n/a", parseTTL(a["max_ttl"])
			is.Note = "issuer_ref " + a["issuer_ref"]
		}
		g.Issuers = append(g.Issuers, is)
	}
}

func certManager(g *Graph, rel, src string) {
	for _, doc := range yamlite.Parse(src) {
		kind, name := doc.Str("kind"), doc.Str("metadata", "name")
		line := 0
		if n := doc.Get("kind"); n != nil {
			line = n.Line
		}
		switch kind {
		case "Issuer", "ClusterIssuer":
			is := Issuer{ID: "cert-manager:" + kind + "/" + name, Kind: "cert-manager", File: rel, Line: line, KeyAlg: "unknown"}
			switch {
			case doc.Get("spec", "selfSigned") != nil:
				is.Root, is.Note = true, "self-signed issuer"
			case doc.Str("spec", "ca", "secretName") != "":
				is.Note = "CA key in Secret " + doc.Str("spec", "ca", "secretName")
			case doc.Get("spec", "vault") != nil:
				is.Note = "Vault " + doc.Str("spec", "vault", "path")
			default:
				continue
			}
			g.Issuers = append(g.Issuers, is)
		case "Certificate":
			if doc.Str("spec", "isCA") != "true" {
				if d := parseTTL(doc.Str("spec", "duration")); d > 0 {
					ref := "cert-manager:" + doc.Str("spec", "issuerRef", "kind") + "/" + doc.Str("spec", "issuerRef", "name")
					for i := range g.Issuers {
						if g.Issuers[i].ID == ref && d > g.Issuers[i].MaxLife {
							g.Issuers[i].MaxLife = d
						}
					}
				}
				continue
			}
			alg := doc.Str("spec", "privateKey", "algorithm")
			size := doc.Str("spec", "privateKey", "size")
			ka := "RSA-2048" // cert-manager's default when privateKey is not set
			switch strings.ToUpper(alg) {
			case "ECDSA":
				if size == "" {
					size = "256"
				}
				ka = normAlg("ec/" + size)
			case "RSA":
				if size == "" {
					size = "2048"
				}
				ka = "RSA-" + size
			case "ED25519":
				ka = "Ed25519"
			}
			g.Issuers = append(g.Issuers, Issuer{ID: "cert-manager:Certificate/" + name, Kind: "cert-manager", File: rel, Line: line, KeyAlg: ka,
				Note: "CA certificate in Secret " + doc.Str("spec", "secretName") + ", from " + doc.Str("spec", "issuerRef", "name")})
		case "Bundle":
			c := Channel{ID: "trust-manager:Bundle/" + name, Kind: "trust-manager", File: rel, Line: line,
				Target: doc.Str("spec", "target", "configMap", "key")}
			if s := doc.Get("spec", "sources"); s != nil {
				for _, it := range s.Items() {
					switch {
					case it.Get("configMap") != nil:
						c.Sources = append(c.Sources, "configMap "+it.Str("configMap", "name")+"/"+it.Str("configMap", "key"))
					case it.Get("secret") != nil:
						c.Sources = append(c.Sources, "secret "+it.Str("secret", "name")+"/"+it.Str("secret", "key"))
					case it.Get("useDefaultCAs") != nil:
						c.Sources = append(c.Sources, "default CAs")
					case it.Get("inLine") != nil:
						c.Sources = append(c.Sources, "inLine")
					}
				}
			}
			// Anchors written inline in the Bundle are read, so a re-scan can see
			// the new anchor after step 2's edit.
			c.Anchors = anchors(&Graph{}, rel, src)
			g.Channels = append(g.Channels, c)
		case "ClusterTrustBundle":
			g.Channels = append(g.Channels, Channel{ID: "ClusterTrustBundle/" + name, Kind: "cluster-trust-bundle", File: rel, Line: line,
				Target: "signer " + doc.Str("spec", "signerName")})
		}
	}
}

// pemCerts finds certificates in any text, including indented PEM inside
// YAML block scalars, and returns them with their lines.
func pemCerts(src string) ([]*x509.Certificate, []int) {
	var cs []*x509.Certificate
	var ls []int
	for _, m := range rePEM.FindAllStringSubmatchIndex(src, -1) {
		body := strings.Join(strings.Fields(src[m[4]:m[5]]), "")
		blk, _ := pem.Decode([]byte("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n"))
		if blk == nil {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		cs = append(cs, c)
		ls = append(ls, reLineOff(src, m[0]))
	}
	return cs, ls
}

// CertKeyAlg names a certificate's key algorithm. Go 1.27 parses ML-DSA
// keys (crypto/mldsa); the OIDs of RFC 9881 are also read from the raw key
// info, so a certificate whose key Go does not parse is still named.
func CertKeyAlg(c *x509.Certificate) string { return certKeyAlg(c) }

// CertSigAlg names the algorithm the issuer signed the certificate with.
func CertSigAlg(c *x509.Certificate) string {
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &outer); err != nil {
		return "unknown"
	}
	switch outer.Alg.Algorithm.String() {
	case "2.16.840.1.101.3.4.3.17":
		return "ML-DSA-44"
	case "2.16.840.1.101.3.4.3.18":
		return "ML-DSA-65"
	case "2.16.840.1.101.3.4.3.19":
		return "ML-DSA-87"
	case "1.3.6.1.5.5.7.6.67": // id-alg-mtcProof (Merkle Tree Certificates)
		return "MTC"
	}
	return c.SignatureAlgorithm.String()
}

func certKeyAlg(c *x509.Certificate) string {
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
		return "P-" + strconv.Itoa(k.Curve.Params().BitSize)
	}
	if k, ok := c.PublicKey.(*mldsa.PublicKey); ok {
		return map[mldsa.Parameters]string{mldsa.MLDSA44(): "ML-DSA-44", mldsa.MLDSA65(): "ML-DSA-65", mldsa.MLDSA87(): "ML-DSA-87"}[k.Parameters()]
	}
	return keyAlgFromSPKI(c.RawSubjectPublicKeyInfo, c)
}

var mldsaOIDs = map[string]string{"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11": "ML-DSA-44",
	"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12": "ML-DSA-65", "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13": "ML-DSA-87"}

func keyAlgFromSPKI(spki []byte, c *x509.Certificate) string {
	for oid, name := range mldsaOIDs {
		if strings.Contains(string(spki[:min(len(spki), 24)]), oid) {
			return name
		}
	}
	switch c.PublicKeyAlgorithm {
	case x509.RSA:
		if k, ok := c.PublicKey.(*rsa.PublicKey); ok {
			return "RSA-" + strconv.Itoa(k.N.BitLen())
		}
	case x509.Ed25519:
		return "Ed25519"
	}
	return "unknown"
}

func anchors(g *Graph, rel, src string) []string {
	cs, ls := pemCerts(src)
	var ids []string
	for i, c := range cs {
		if !c.IsCA {
			continue
		}
		h := sha256.Sum256(c.Raw)
		id := hex.EncodeToString(h[:])
		ids = append(ids, id)
		g.Anchors = append(g.Anchors, Anchor{SHA256: id, Subject: c.Subject.String(), KeyAlg: certKeyAlg(c), Self: c.Subject.String() == c.Issuer.String(),
			NotAfter: c.NotAfter, File: rel, Line: ls[i]})
	}
	return ids
}

func stepCA(g *Graph, rel string, b []byte) {
	var cfg struct {
		Root      any    `json:"root"`
		Crt       string `json:"crt"`
		Authority struct {
			Claims struct {
				Max string `json:"maxTLSCertDuration"`
			} `json:"claims"`
		} `json:"authority"`
	}
	if json.Unmarshal(b, &cfg) != nil || cfg.Crt == "" {
		return
	}
	max := parseTTL(cfg.Authority.Claims.Max)
	if max == 0 {
		max = 24 * time.Hour // step-ca's default maximum TLS certificate duration
	}
	g.Issuers = append(g.Issuers, Issuer{ID: "step-ca:" + rel, Kind: "step-ca", File: rel, Line: 1, KeyAlg: "unknown", MaxLife: max,
		Note: "intermediate " + cfg.Crt})
}

// runtimes maps what a repository says about a workload's TLS stack to
// ML-DSA support in certificates and TLS 1.3. Only entries with a source
// or a lab measurement are "yes" or "no"; everything else is unknown and
// must be proved in step 3 of the playbook.
func runtimeSupport(rt string) (string, string) {
	if v, ok := strings.CutPrefix(rt, "go"); ok {
		// go.mod may name a patch release ("go 1.27.4"): compare the minor only.
		parts := strings.Split(strings.TrimPrefix(v, "1."), ".")
		minor, err := strconv.Atoi(parts[0])
		switch {
		case err != nil:
			return "unknown", "Go version not recognised"
		case minor >= 27:
			// Go 1.27 verifies ML-DSA chains, but leaves ML-DSA out of the
			// signature_algorithms_cert it sends (go.dev/issue/82536). The lab
			// (TestGo127MLDSA, Go 1.27.5) measures both sides: a Go server sends
			// its ML-DSA chain and the Go client accepts it; an OpenSSL 4.0 server
			// has no chain the client listed and fails the handshake. So the
			// answer depends on the server, and each pair is proved in step 3.
			return "unknown", "measured on Go 1.27.5: accepts an ML-DSA chain from a Go server, but omits ML-DSA from signature_algorithms_cert, so an OpenSSL server fails the handshake; prove each pair in step 3"
		}
		return "no", "measured: Go 1.24 refuses an ML-DSA chain (lab)"
	}
	if v, ok := strings.CutPrefix(rt, "java"); ok {
		if n, _ := strconv.Atoi(v); n <= 21 {
			return "no", "measured: Java 21 refuses an ML-DSA chain (lab)"
		}
		return "unknown", "JDK 24 adds ML-DSA signatures (JEP 497); TLS use must be tested"
	}
	if v, ok := strings.CutPrefix(rt, "node"); ok {
		if n, _ := strconv.Atoi(v); n >= 22 {
			return "unknown", "measured: Node 22.23 with OpenSSL 3.5.9 accepts ML-DSA; earlier 22.x builds bundle older OpenSSL"
		}
		return "no", "Node before 22 bundles OpenSSL without ML-DSA"
	}
	return "unknown", "runtime not recognised"
}

func dockerfile(g *Graph, rel, src string) {
	for _, m := range reCopyCA.FindAllStringSubmatchIndex(src, -1) {
		g.Channels = append(g.Channels, Channel{ID: "image:" + rel + ":" + strconv.Itoa(reLineOff(src, m[0])), Kind: "image", File: rel,
			Line: reLineOff(src, m[0]), Sources: []string{src[m[2]:m[3]]}, Target: src[m[4]:m[5]]})
	}
	froms := reFrom.FindAllStringSubmatch(src, -1)
	if len(froms) == 0 {
		return
	}
	last := strings.ToLower(froms[len(froms)-1][1])
	rt := "unknown"
	switch {
	case strings.Contains(last, "temurin:") || strings.Contains(last, "openjdk:") || strings.Contains(last, "corretto:"):
		rt = "java" + regexp.MustCompile(`:(\d+)`).FindStringSubmatch(last)[1]
	case strings.HasPrefix(last, "node:"):
		rt = "node" + strings.SplitN(strings.TrimPrefix(last, "node:"), ".", 2)[0]
		rt = strings.SplitN(rt, "-", 2)[0]
	}
	if rt != "unknown" {
		s, basis := runtimeSupport(rt)
		g.Workloads = append(g.Workloads, Workload{ID: "image:" + rel, Runtime: rt, File: rel, MLDSA: s, Basis: basis})
	}
}

// Collect walks a repository.
func Collect(root string) Graph {
	var g Graph
	type later struct{ rel, src string }
	var certMgr []later
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || n == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		info, _ := d.Info()
		if info == nil || info.Size() > 2<<20 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		src := string(b)
		base := filepath.Base(p)
		switch {
		case strings.HasSuffix(p, ".tf"):
			terraform(&g, rel, src)
		case strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml"):
			if strings.Contains(src, "cert-manager.io") || strings.Contains(src, "trust.cert-manager.io") || strings.Contains(src, "ClusterTrustBundle") {
				certMgr = append(certMgr, later{rel, src})
			}
		case base == "ca.json":
			stepCA(&g, rel, b)
		case strings.HasPrefix(base, "Dockerfile"):
			dockerfile(&g, rel, src)
		case base == "go.mod":
			if m := reGoMod.FindAllStringSubmatch(src, -1); m != nil {
				rt := "go" + m[len(m)-1][1]
				s, basis := runtimeSupport(rt)
				g.Workloads = append(g.Workloads, Workload{ID: "go:" + filepath.Dir(rel), Runtime: rt, File: rel, MLDSA: s,
					Basis: basis + " (version from go.mod; the binary's toolchain may be newer)"})
			}
		}
		if strings.Contains(src, "-----BEGIN CERTIFICATE-----") {
			if ids := anchors(&g, rel, src); len(ids) > 0 && !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
				g.Channels = append(g.Channels, Channel{ID: "pem:" + rel, Kind: "pem-bundle", File: rel, Line: 1, Anchors: ids})
			}
		}
		return nil
	})
	// cert-manager issuers first, so Certificate durations attach to them.
	sort.SliceStable(certMgr, func(i, j int) bool {
		return strings.Contains(certMgr[i].src, "Issuer") && !strings.Contains(certMgr[j].src, "Issuer")
	})
	for _, l := range certMgr {
		certManager(&g, l.rel, l.src)
		if strings.Contains(l.src, "ClusterTrustBundle") {
			ids := anchors(&Graph{}, l.rel, l.src)
			for i := range g.Channels {
				if g.Channels[i].Kind == "cluster-trust-bundle" && g.Channels[i].File == l.rel {
					g.Channels[i].Anchors = ids
				}
			}
		}
	}
	return g
}

// Decision is the algorithm the playbook proposes for a new hierarchy.
type Decision struct {
	Alg      string   `json:"alg"`
	Interim  bool     `json:"interim"`
	Blockers []string `json:"blockers,omitempty"`
	Reason   string   `json:"reason"`
}

// Choose applies the build plan's rule: ML-DSA where every relying party
// in the graph supports it, otherwise P-384, recorded as an interim.
func Choose(g Graph) Decision {
	var blockers []string
	for _, w := range g.Workloads {
		if w.MLDSA != "yes" {
			blockers = append(blockers, fmt.Sprintf("%s (%s): %s", w.ID, w.Runtime, w.MLDSA))
		}
	}
	if len(g.Workloads) == 0 {
		blockers = append(blockers, "no relying party identified: support cannot be shown")
	}
	if len(blockers) > 0 {
		return Decision{Alg: "P-384", Interim: true, Blockers: blockers,
			Reason: "at least one relying party cannot be shown to accept ML-DSA; P-384 now, ML-DSA when the blockers clear"}
	}
	return Decision{Alg: "ML-DSA-65", Reason: "every relying party found supports ML-DSA in certificates and TLS 1.3"}
}
