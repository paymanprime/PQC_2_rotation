// Package cbom exports the inventory as a CycloneDX 1.6 cryptography bill
// of materials: algorithms, certificates, keys and protocol
// configurations as cryptographic-asset components, with where each was
// found and how it depends on the others.
package cbom

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/queue"
	"github.com/paymanprime/rotation_pqc/internal/tokenkey"
)

type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []Component `json:"components"`
	} `json:"tools"`
	Component *Component `json:"component,omitempty"`
}

type Component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	Crypto     *Crypto    `json:"cryptoProperties,omitempty"`
	Evidence   *Evidence  `json:"evidence,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

type Occurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

type Crypto struct {
	AssetType   string           `json:"assetType"`
	Algorithm   *AlgorithmProps  `json:"algorithmProperties,omitempty"`
	Certificate *CertificateProp `json:"certificateProperties,omitempty"`
	Related     *RelatedProps    `json:"relatedCryptoMaterialProperties,omitempty"`
	Protocol    *ProtocolProps   `json:"protocolProperties,omitempty"`
	OID         string           `json:"oid,omitempty"`
}

type AlgorithmProps struct {
	Primitive       string   `json:"primitive"`
	ParameterSet    string   `json:"parameterSetIdentifier,omitempty"`
	Curve           string   `json:"curve,omitempty"`
	Functions       []string `json:"cryptoFunctions,omitempty"`
	ClassicalLevel  *int     `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumCat  *int     `json:"nistQuantumSecurityLevel,omitempty"`
	ExecutionEnv    string   `json:"executionEnvironment,omitempty"`
	ImplementationP string   `json:"implementationPlatform,omitempty"`
}

type CertificateProp struct {
	SubjectName         string `json:"subjectName,omitempty"`
	IssuerName          string `json:"issuerName,omitempty"`
	NotValidBefore      string `json:"notValidBefore,omitempty"`
	NotValidAfter       string `json:"notValidAfter,omitempty"`
	SubjectPublicKeyRef string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat   string `json:"certificateFormat,omitempty"`
}

type RelatedProps struct {
	Type         string `json:"type"`
	ID           string `json:"id,omitempty"`
	State        string `json:"state,omitempty"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
}

type ProtocolProps struct {
	Type      string   `json:"type"`
	Version   string   `json:"version,omitempty"`
	CryptoRef []string `json:"cryptoRefArray,omitempty"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

func ip(n int) *int { return &n }

// algorithm describes the named algorithms the collectors report.
type alg struct {
	primitive, param, curve string
	classical, quantum      int
	funcs                   []string
}

var algorithms = map[string]alg{
	"ECDSA-P256":                    {"signature", "", "secp256r1", 128, 0, []string{"sign", "verify"}},
	"ECDSA-P384":                    {"signature", "", "secp384r1", 192, 0, []string{"sign", "verify"}},
	"ECDSA-P521":                    {"signature", "", "secp521r1", 256, 0, []string{"sign", "verify"}},
	"RSA-2048":                      {"signature", "2048", "", 112, 0, []string{"sign", "verify"}},
	"RSA-3072":                      {"signature", "3072", "", 128, 0, []string{"sign", "verify"}},
	"RSA-4096":                      {"signature", "4096", "", 140, 0, []string{"sign", "verify"}},
	"RSA-1024":                      {"signature", "1024", "", 80, 0, []string{"sign", "verify"}},
	"Ed25519":                       {"signature", "", "ed25519", 128, 0, []string{"sign", "verify"}},
	"X25519":                        {"key-agree", "", "x25519", 128, 0, []string{"keygen", "keyderive"}},
	"P-256":                         {"key-agree", "", "secp256r1", 128, 0, []string{"keygen", "keyderive"}},
	"P-384":                         {"key-agree", "", "secp384r1", 192, 0, []string{"keygen", "keyderive"}},
	"P-521":                         {"key-agree", "", "secp521r1", 256, 0, []string{"keygen", "keyderive"}},
	"X25519MLKEM768":                {"kem", "768", "x25519", 128, 3, []string{"keygen", "encapsulate", "decapsulate"}},
	"SecP256r1MLKEM768":             {"kem", "768", "secp256r1", 128, 3, []string{"keygen", "encapsulate", "decapsulate"}},
	"SecP384r1MLKEM1024":            {"kem", "1024", "secp384r1", 192, 5, []string{"keygen", "encapsulate", "decapsulate"}},
	"mlkem768x25519-sha256":         {"kem", "768", "x25519", 128, 3, []string{"keygen", "encapsulate", "decapsulate"}},
	"sntrup761x25519-sha512":        {"kem", "761", "x25519", 128, -1, []string{"keygen", "encapsulate", "decapsulate"}},
	"curve25519-sha256":             {"key-agree", "", "x25519", 128, 0, []string{"keygen", "keyderive"}},
	"ecdh-sha2-nistp256":            {"key-agree", "", "secp256r1", 128, 0, []string{"keygen", "keyderive"}},
	"ecdh-sha2-nistp384":            {"key-agree", "", "secp384r1", 192, 0, []string{"keygen", "keyderive"}},
	"diffie-hellman-group16-sha512": {"key-agree", "4096", "", 140, 0, []string{"keygen", "keyderive"}},
	// Stage 4: ML-DSA (FIPS 204), NIST categories 2, 3 and 5.
	"ML-DSA-44": {"signature", "44", "", 128, 2, []string{"keygen", "sign", "verify"}},
	"ML-DSA-65": {"signature", "65", "", 192, 3, []string{"keygen", "sign", "verify"}},
	"ML-DSA-87": {"signature", "87", "", 256, 5, []string{"keygen", "sign", "verify"}},
}

// normal maps a collector's name for a group, method or key type to the
// algorithm table's name, or "" when unknown.
func normal(s string) string {
	s = strings.TrimSpace(strings.TrimLeft(s, "?*-"))
	l := strings.ToLower(strings.TrimSuffix(s, "@openssh.com"))
	switch l {
	case "ec256", "ecdsa-p256":
		return "ECDSA-P256"
	case "ec384":
		return "ECDSA-P384"
	case "ec521":
		return "ECDSA-P521"
	case "rsa2048":
		return "RSA-2048"
	case "rsa3072":
		return "RSA-3072"
	case "rsa4096":
		return "RSA-4096"
	case "x25519", "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024":
		for k := range algorithms {
			if strings.EqualFold(k, l) {
				return k
			}
		}
	case "ml-dsa-44", "mldsa44", "id-ml-dsa-44":
		return "ML-DSA-44"
	case "ml-dsa-65", "mldsa65", "id-ml-dsa-65":
		return "ML-DSA-65"
	case "ml-dsa-87", "mldsa87", "id-ml-dsa-87":
		return "ML-DSA-87"
	case "prime256v1", "secp256r1", "p-256":
		return "P-256"
	case "secp384r1", "p-384":
		return "P-384"
	case "secp521r1", "p-521":
		return "P-521"
	}
	for k := range algorithms {
		if k == l || k == s {
			return k
		}
	}
	return ""
}

func ref(kind, s string) string { return "crypto/" + kind + "/" + s }

func hashRef(kind string, parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return ref(kind, hex.EncodeToString(h[:6]))
}

type Input struct {
	Repository string
	Commit     string
	Certs      []queue.Item
	Kex        []kex.Finding
	Tokens     []tokenkey.Finding
	Now        time.Time
	Serial     string // urn:uuid:...; random if empty
	Tool       string // version of the exporter
}

// Build assembles the BOM. Every algorithm appears once, and every
// certificate, key and protocol configuration refers to it.
func Build(in Input) BOM {
	b := BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: in.Serial, Version: 1}
	b.Metadata.Timestamp = in.Now.UTC().Format(time.RFC3339)
	b.Metadata.Tools.Components = []Component{{Type: "application", Name: "rotation-autopilot", Version: in.Tool}}
	if in.Repository != "" {
		b.Metadata.Component = &Component{Type: "application", Name: in.Repository, Version: in.Commit}
	}
	used := map[string]bool{}
	use := func(name string) string {
		if name == "" {
			return ""
		}
		used[name] = true
		return ref("algorithm", name)
	}
	deps := map[string][]string{}
	for _, it := range in.Certs {
		f := it.Finding
		key := use(normal(f.KeyType))
		keyRef := hashRef("key", f.Client, f.File, f.Subject)
		certRef := hashRef("certificate", f.Client, f.File, f.Subject)
		cp := &CertificateProp{SubjectName: "CN=" + strings.Split(f.Subject, ",")[0], SubjectPublicKeyRef: keyRef, CertificateFormat: "X.509"}
		if !f.NotBefore.IsZero() {
			cp.NotValidBefore = f.NotBefore.UTC().Format(time.RFC3339)
			cp.NotValidAfter = f.NotAfter.UTC().Format(time.RFC3339)
		}
		b.Components = append(b.Components,
			Component{Type: "cryptographic-asset", BOMRef: certRef, Name: f.Subject, Crypto: &Crypto{AssetType: "certificate", Certificate: cp},
				Evidence:   &Evidence{Occurrences: []Occurrence{{Location: f.File, Line: f.Line}}},
				Properties: []Property{{"autopilot:client", f.Client}, {"autopilot:ca", f.CA}, {"autopilot:status", it.Status}, {"autopilot:target", it.Target}}},
			Component{Type: "cryptographic-asset", BOMRef: keyRef, Name: f.Subject + " key", Crypto: &Crypto{AssetType: "related-crypto-material",
				Related: &RelatedProps{Type: "public-key", AlgorithmRef: key, Size: keySize(f.KeyType), State: "active"}}})
		deps[certRef] = append(deps[certRef], keyRef)
		if key != "" {
			deps[keyRef] = append(deps[keyRef], key)
		}
	}
	for _, f := range in.Kex {
		pref := hashRef("protocol", f.Client, f.File, f.Subject, f.Rule)
		var refs []string
		for _, g := range splitList(f.Surface, f.Current) {
			if r := use(normal(g)); r != "" && !contains(refs, r) {
				refs = append(refs, r)
			}
		}
		version := ""
		if f.Surface == "tls" {
			version = "1.3"
		}
		b.Components = append(b.Components, Component{Type: "cryptographic-asset", BOMRef: pref, Name: f.Client + " " + f.Subject,
			Crypto:     &Crypto{AssetType: "protocol", Protocol: &ProtocolProps{Type: f.Surface, Version: version, CryptoRef: refs}},
			Evidence:   &Evidence{Occurrences: []Occurrence{{Location: f.File, Line: f.Line}}},
			Properties: []Property{{"autopilot:rule", f.Rule}, {"autopilot:status", string(f.Status)}, {"autopilot:current", f.Current}, {"autopilot:target", f.Target}}})
		if len(refs) > 0 {
			deps[pref] = refs
		}
	}
	for _, t := range in.Tokens {
		name := map[string]string{"RSA": fmt.Sprintf("RSA-%d", t.Bits), "EC": fmt.Sprintf("ECDSA-P%d", t.Bits), "OKP": "Ed25519", "AKP": t.Alg}[t.Kty]
		if t.Kty == "AKP" {
			t.Bits = 0 // ML-DSA has parameter sets, not key sizes
		}
		a := use(normal(name))
		kr := hashRef("key", t.File, t.Kid)
		b.Components = append(b.Components, Component{Type: "cryptographic-asset", BOMRef: kr, Name: "token signing key " + t.Kid,
			Crypto:     &Crypto{AssetType: "related-crypto-material", Related: &RelatedProps{Type: "public-key", ID: t.Kid, State: "active", AlgorithmRef: a, Size: t.Bits}},
			Evidence:   &Evidence{Occurrences: []Occurrence{{Location: t.File}}},
			Properties: []Property{{"autopilot:status", t.Status}}})
		if a != "" {
			deps[kr] = []string{a}
		}
	}
	names := make([]string, 0, len(used))
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		a := algorithms[n]
		ap := &AlgorithmProps{Primitive: a.primitive, ParameterSet: a.param, Curve: a.curve, Functions: a.funcs, ClassicalLevel: ip(a.classical), ExecutionEnv: "software-plain-ram"}
		if a.quantum >= 0 {
			ap.NISTQuantumCat = ip(a.quantum)
		}
		b.Components = append(b.Components, Component{Type: "cryptographic-asset", BOMRef: ref("algorithm", n), Name: n, Crypto: &Crypto{AssetType: "algorithm", Algorithm: ap}})
	}
	refs := make([]string, 0, len(deps))
	for r := range deps {
		refs = append(refs, r)
	}
	sort.Strings(refs)
	for _, r := range refs {
		b.Dependencies = append(b.Dependencies, Dependency{Ref: r, DependsOn: deps[r]})
	}
	return b
}

func keySize(kt string) int {
	switch {
	case strings.HasPrefix(kt, "rsa"):
		var n int
		fmt.Sscanf(kt, "rsa%d", &n)
		return n
	case strings.HasPrefix(kt, "ec"):
		var n int
		fmt.Sscanf(kt, "ec%d", &n)
		return n
	}
	return 0
}

// splitList reads the groups or methods out of a collector's current value.
func splitList(surface, cur string) []string {
	if surface == "ssh" {
		return strings.Split(strings.TrimLeft(cur, "+-^"), ",")
	}
	return strings.FieldsFunc(cur, func(r rune) bool { return r == ':' || r == '/' || r == ',' })
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
