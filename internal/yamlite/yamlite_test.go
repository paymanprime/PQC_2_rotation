package yamlite

import "testing"

const certs = `# two documents
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: edge
  namespace: web
spec:
  secretName: edge-tls   # comment
  dnsNames:
    - edge.example.com
    - "www.example.com"
  privateKey:
    algorithm: ECDSA
    size: 256
  issuerRef:
    name: gts
    kind: ClusterIssuer
---
apiVersion: v1
kind: ConfigMap
data:
  script: |
    key: not-a-key
    other: also-not
  after: "x: y"
`

func TestParse(t *testing.T) {
	docs := Parse(certs)
	if len(docs) != 2 {
		t.Fatalf("%d documents", len(docs))
	}
	d := docs[0]
	if d.Str("kind") != "Certificate" || d.Str("spec", "privateKey", "algorithm") != "ECDSA" ||
		d.Str("spec", "privateKey", "size") != "256" || d.Str("spec", "issuerRef", "kind") != "ClusterIssuer" {
		t.Fatalf("values wrong")
	}
	if n := d.Get("spec", "privateKey", "size"); n.Line != 14 || n.Indent != 4 {
		t.Fatalf("size at line %d indent %d", n.Line, n.Indent)
	}
	if items := d.Get("spec", "dnsNames").Items(); len(items) != 2 || items[1].Value != "www.example.com" {
		t.Fatalf("items %+v", items)
	}
	if d.Str("spec", "secretName") != "edge-tls" {
		t.Fatal("comment not stripped")
	}
	if docs[1].Get("data", "key") != nil || docs[1].Str("data", "after") != "x: y" {
		t.Fatal("block scalar content leaked into keys")
	}
}

func TestSequenceOfMappings(t *testing.T) {
	src := "services:\n  traefik:\n    command:\n      - --providers.docker=true\n      - --certificatesresolvers.le.acme.keytype=EC256\nlisteners:\n  - name: a\n    port: 443\n  - name: b\n"
	d := Parse(src)[0]
	cmd := d.Get("services", "traefik", "command").Items()
	if len(cmd) != 2 || cmd[1].Value != "--certificatesresolvers.le.acme.keytype=EC256" || cmd[1].Line != 5 {
		t.Fatalf("command items %+v", cmd)
	}
	ls := d.Get("listeners").Items()
	if len(ls) != 2 || ls[0].Str("port") != "443" || ls[1].Str("name") != "b" {
		t.Fatalf("listeners %+v", ls)
	}
}
