package platform

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/paymanprime/rotation_pqc/internal/cbom"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/queue"
	"github.com/paymanprime/rotation_pqc/internal/tokenkey"
)

// Version is the platform's release, set at build time.
var Version = "dev"

// CBOM is a CycloneDX 1.6 cryptography bill of materials of everything the
// platform knows about a tenant now: certificates, key-exchange settings
// and token keys, from every repository and AWS account it scans. It is
// built from the stored findings when asked for, so it is never stale.
func (p *Platform) CBOM(ctx context.Context, tenant, name string) (cbom.BOM, error) {
	fs, err := p.DB.OpenFindings(ctx, tenant)
	if err != nil {
		return cbom.BOM{}, err
	}
	in := cbom.Input{Repository: name, Now: p.now(), Serial: "urn:uuid:" + uuid4(), Tool: Version}
	for _, f := range fs {
		var l struct {
			Repo, File, Subject string
			Line                int
			Region, ARN         string
		}
		json.Unmarshal(f.Location, &l)
		file := l.Repo + "/" + l.File
		if f.Source == "aws" {
			file = "aws:" + l.Region + ":" + l.ARN
		}
		switch f.Surface {
		case "cert":
			in.Certs = append(in.Certs, queue.Item{Finding: collect.Finding{ID: f.FID, Client: f.Client, File: file, Line: l.Line,
				Subject: l.Subject, KeyType: f.Current}, Status: f.Status, Target: f.Target})
		case "tls", "ssh":
			in.Kex = append(in.Kex, kex.Finding{ID: f.FID, Surface: f.Surface, Client: f.Client, File: file, Line: l.Line,
				Subject: l.Subject, Rule: f.Rule, Current: f.Current, Target: f.Target, Status: kex.Status(f.Status)})
		case "pki":
			// A CA the repository configures: a certificate asset with the
			// CA's key, when the repository says what it is.
			if f.Current == "unknown" || f.Current == "" {
				continue
			}
			in.Certs = append(in.Certs, queue.Item{Finding: collect.Finding{ID: f.FID, Client: "pki/" + f.Client, File: file, Line: l.Line,
				Subject: l.Subject, KeyType: f.Current}, Status: f.Status, Target: f.Target})
		case "token":
			// Current is "RSA 2048 RS256", "EC 256 ES256" or "OKP 255".
			t := tokenkey.Finding{File: file, Kid: strings.TrimPrefix(l.Subject, "kid "), Status: f.Status}
			parts := strings.Fields(f.Current)
			if len(parts) > 0 {
				t.Kty = parts[0]
			}
			if len(parts) > 1 {
				t.Bits, _ = strconv.Atoi(parts[1])
			}
			if len(parts) > 2 {
				t.Alg = parts[2]
			}
			in.Tokens = append(in.Tokens, t)
		}
	}
	return cbom.Build(in), nil
}

func uuid4() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
