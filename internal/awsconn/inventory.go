package awsconn

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/catalogue"
	"github.com/paymanprime/rotation_pqc/internal/collect"
	"github.com/paymanprime/rotation_pqc/internal/deadline"
	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/queue"
)

// Inventory is one connection's findings.
type Inventory struct {
	Certs     []queue.Item  `json:"certificates"`
	Listeners []kex.Finding `json:"listeners"`
	Skipped   []string      `json:"skipped,omitempty"`
	Problems  []string      `json:"problems,omitempty"`
}

// acmKey maps ACM's key algorithm to the catalogue's family. botocore's
// model spells the values with underscores (EC_prime256v1); hyphenated
// spellings are accepted too.
var acmKey = map[string]string{"EC_prime256v1": "ec256", "EC_secp384r1": "ec384", "EC_secp521r1": "ec521",
	"RSA_1024": "rsa1024", "RSA_2048": "rsa2048", "RSA_3072": "rsa3072", "RSA_4096": "rsa4096"}

// Scan assumes the customer's role and builds the inventory for the regions.
func Scan(ctx context.Context, ours *Client, roleARN, externalID, tenant string, regions []string, now time.Time, margin time.Duration) (Inventory, error) {
	var inv Inventory
	creds, err := ours.AssumeRole(ctx, "us-east-1", roleARN, externalID, "autopilot-"+tenant[:min(8, len(tenant))])
	if err != nil {
		return inv, err
	}
	c := &Client{Creds: creds, HTTP: ours.HTTP, Now: ours.Now, Endpoint: ours.Endpoint}
	inUse := map[string][]string{}
	var findings []collect.Finding
	for _, region := range regions {
		ls, err := c.Listeners(ctx, region)
		if err != nil {
			inv.Problems = append(inv.Problems, fmt.Sprintf("%s listeners: %v", region, err))
		}
		for _, l := range ls {
			for _, cert := range l.Certificates {
				inUse[cert] = append(inUse[cert], fmt.Sprintf("%s:%d", l.LBName, l.Port))
			}
			if l.Protocol != "HTTPS" && l.Protocol != "TLS" {
				continue
			}
			f := kex.ELBPolicyFinding("elb-api", l.ARN, 0, fmt.Sprintf("%s %s:%d", region, l.LBName, l.Port), l.SslPolicy)
			inv.Listeners = append(inv.Listeners, f)
		}
		certs, err := c.ListCertificates(ctx, region)
		if err != nil {
			inv.Problems = append(inv.Problems, fmt.Sprintf("%s certificates: %v", region, err))
		}
		for _, x := range certs {
			ca, renew := "amazon", deadline.ACM
			switch {
			case x.Type == "PRIVATE":
				// Issued by the customer's private CA, which is not in
				// Chrome's root store: outside this deadline.
				inv.Skipped = append(inv.Skipped, x.ARN+": private CA")
				continue
			case x.Type == "IMPORTED":
				ca, renew = "imported", deadline.None
			case x.Origin != "" && x.Origin != "AWS_MANAGED":
				renew = deadline.None // not renewed by ACM's managed renewal; not modelled
			}
			kt := acmKey[strings.ReplaceAll(x.KeyAlg, "-", "_")]
			if kt == "" {
				kt = "unknown"
			}
			findings = append(findings, collect.Finding{ID: x.ARN[strings.LastIndex(x.ARN, "/")+1:], Client: "acm-api", File: x.ARN,
				Subject: x.Domain, KeyType: kt, KeyFrom: "explicit", CA: ca, Renewal: renew, RenewalRule: renew.Source,
				NotBefore: epoch(x.NotBefore), NotAfter: epoch(x.NotAfter), Meta: map[string]string{"arn": x.ARN, "region": region}})
		}
	}
	if regionsInclude(regions, "us-east-1") {
		ds, err := c.Distributions(ctx)
		if err != nil {
			inv.Problems = append(inv.Problems, "cloudfront: "+err.Error())
		}
		for _, d := range ds {
			if d.ACMCert != "" {
				inUse[d.ACMCert] = append(inUse[d.ACMCert], "cloudfront:"+d.ID)
			}
		}
	}
	for i := range findings {
		if u := inUse[findings[i].File]; len(u) > 0 {
			findings[i].Meta["in_use_by"] = strings.Join(u, ",")
		}
	}
	inv.Certs = queue.Build(catalogue.Seed(), findings, queue.Options{Now: now, Margin: margin})
	return inv, nil
}

func regionsInclude(rs []string, r string) bool {
	for _, x := range rs {
		if x == r {
			return true
		}
	}
	return false
}
