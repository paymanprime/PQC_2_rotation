package logtap

import "testing"

func TestFormat(t *testing.T) {
	f, err := CompileFormat(`$remote_addr - [$time_local] "$request" $status $ssl_protocol $ssl_curve "$http_user_agent"`)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := f.Parse(`203.0.113.9 - [10/Mar/2027:10:00:00 +0000] "GET / HTTP/1.1" 200 TLSv1.3 0x11ec "Mozilla/5.0 (X11; Linux x86_64) Chrome/140"`)
	if !ok || Group(m["ssl_curve"]) != "X25519MLKEM768" || DefaultClassifier(m["http_user_agent"]) != "browsers" || m["request"] != "GET / HTTP/1.1" {
		t.Fatalf("%v %v", ok, m)
	}
	if _, ok := f.Parse("garbage"); ok {
		t.Fatal("garbage parsed")
	}
	if _, err := NginxAccess(&Format{}, nil, DefaultClassifier); err == nil {
		t.Fatal("format without $ssl_curve accepted")
	}
}

// The two example lines from AWS's documentation of connection logs, and
// a post-quantum one in the same layout with fields 13 to 15.
func TestALB(t *testing.T) {
	lines := []string{
		`2023-10-04T17:05:15.514108Z 203.0.113.1 36280 443 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 4.036 "CN=amazondomains.com,O=endEntity,L=Seattle,ST=Washington,C=US" NotBefore=2023-09-21T22:43:21Z;NotAfter=2026-06-17T22:43:21Z FEF257372D5C14D4 Success TID_3180a73013c8ca4bac2f731159d4b0fe`,
		`2023-10-04T17:05:15.514108Z 203.0.113.1 36280 443 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 - "CN=amazondomains.com,O=endEntity,L=Seattle,ST=Washington,C=US" NotBefore=2023-09-21T22:43:21Z;NotAfter=2026-06-17T22:43:21Z FEF257372D5C14D4 Failed:ClientCertUntrusted TID_1c71a68d70587445ad5127ff8b2687d7`,
		`2027-03-10T09:00:00.000000Z 198.51.100.7 50123 8443 TLSv1.3 TLS_AES_128_GCM_SHA256 0.004 - - - Success TID_0001 X25519MLKEM768 app/main/50dc6c495c0c9188 10.20.0.17`,
	}
	tl := NewTally()
	ALBConnections(lines, tl)
	// The documented examples predate field 13: they still count, with no group.
	if tl.Skipped != 0 || tl.Handshakes["port-443"] != 2 || tl.Failures["port-443"] != 1 || tl.Reasons["ClientCertUntrusted"] != 1 ||
		tl.Groups["port-8443"]["X25519MLKEM768"] != 1 {
		t.Fatalf("%+v", tl)
	}
	c, ok := ParseALB(lines[2])
	if !ok || c.Latency != 0.004 || c.KeyExchange != "X25519MLKEM768" || c.Status != "Success" {
		t.Fatalf("%+v", c)
	}
	f := splitALB(lines[1])
	if f[7] != "CN=amazondomains.com,O=endEntity,L=Seattle,ST=Washington,C=US" || f[10] != "Failed:ClientCertUntrusted" {
		t.Fatalf("%q", f)
	}
	// One listener at a time, under one class, for a canary.
	on := NewTally()
	ALBListener(lines, 443, on)
	if on.Handshakes["alb"] != 2 || on.Failures["alb"] != 1 || len(on.Handshakes) != 1 {
		t.Fatalf("port 443: %+v", on)
	}
	every := NewTally()
	ALBListener(lines, 0, every)
	if every.Handshakes["alb"] != 3 {
		t.Fatalf("every port: %+v", every)
	}
}

func TestPQShare(t *testing.T) {
	tl := NewTally()
	for _, g := range []string{"0x11ec", "X25519", "x25519mlkem768", "prime256v1"} {
		tl.add("browsers", Group(g), true, "")
	}
	if tl.PQShare("browsers") != 0.5 {
		t.Fatal(tl.PQShare("browsers"))
	}
}

// With $connection_requests in the format, a keep-alive connection that
// carried three requests counts once.
func TestConnectionsNotRequests(t *testing.T) {
	f, _ := CompileFormat(`$connection_requests $ssl_protocol $ssl_curve "$http_user_agent"`)
	lines := []string{`1 TLSv1.3 X25519 "curl/8.5.0"`, `2 TLSv1.3 X25519 "curl/8.5.0"`, `3 TLSv1.3 X25519 "curl/8.5.0"`, `1 TLSv1.3 X25519MLKEM768 "Go-http-client/2.0"`}
	tl, err := NginxAccess(f, lines, DefaultClassifier)
	if err != nil || tl.Handshakes["openssl-clients"] != 1 || tl.Handshakes["go"] != 1 {
		t.Fatalf("%v %+v", err, tl)
	}
}
