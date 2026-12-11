package awsconn

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client calls AWS with one set of credentials.
type Client struct {
	Creds    Credentials
	Provider func(context.Context) (Credentials, error) // used instead of Creds when set
	HTTP     *http.Client
	Now      func() time.Time
	Endpoint func(service, region string) string // https://acm.eu-west-1.amazonaws.com
}

// DefaultEndpoint is the public regional endpoint; CloudFront is global.
func DefaultEndpoint(service, region string) string {
	switch service {
	case "cloudfront":
		return "https://cloudfront.amazonaws.com"
	case "sts":
		return "https://sts." + region + ".amazonaws.com"
	}
	return "https://" + service + "." + region + ".amazonaws.com"
}

func (c *Client) do(ctx context.Context, method, service, region, path string, query url.Values, hdr map[string]string, body []byte) ([]byte, error) {
	u := c.Endpoint(service, region) + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	creds, err := c.Credentials(ctx)
	if err != nil {
		return nil, err
	}
	Sign(req, body, creds, region, service, now())
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s: %d %s", service, method, resp.StatusCode, strings.TrimSpace(string(data[:min(len(data), 300)])))
	}
	return data, nil
}

// AssumeRole returns 15-minute credentials for the customer's role. The
// external identifier is the tenant's; without it the role's trust policy
// refuses us, which stops one customer from pointing us at another's role.
func (c *Client) AssumeRole(ctx context.Context, region, roleARN, externalID, session string) (Credentials, error) {
	form := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {roleARN},
		"RoleSessionName": {session}, "ExternalId": {externalID}, "DurationSeconds": {"900"}}
	data, err := c.do(ctx, "POST", "sts", region, "/", nil, map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, []byte(form.Encode()))
	if err != nil {
		return Credentials{}, err
	}
	var r struct {
		Result struct {
			Credentials struct {
				AccessKeyID     string    `xml:"AccessKeyId"`
				SecretAccessKey string    `xml:"SecretAccessKey"`
				SessionToken    string    `xml:"SessionToken"`
				Expiration      time.Time `xml:"Expiration"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleResult"`
	}
	if err := xml.Unmarshal(data, &r); err != nil {
		return Credentials{}, err
	}
	k := r.Result.Credentials
	if k.AccessKeyID == "" {
		return Credentials{}, fmt.Errorf("AssumeRole returned no credentials")
	}
	return Credentials{AccessKeyID: k.AccessKeyID, SecretAccessKey: k.SecretAccessKey, SessionToken: k.SessionToken, Expires: k.Expiration}, nil
}

// Certificate is an ACM certificate summary.
type Certificate struct {
	ARN       string  `json:"CertificateArn"`
	Domain    string  `json:"DomainName"`
	KeyAlg    string  `json:"KeyAlgorithm"`
	Type      string  `json:"Type"`
	InUse     bool    `json:"InUse"`
	Status    string  `json:"Status"`
	NotBefore float64 `json:"NotBefore"`
	NotAfter  float64 `json:"NotAfter"`
	Origin    string  `json:"CertificateKeyPairOrigin"`
	Region    string  `json:"-"`
}

// ACM's ListCertificates returns only RSA_2048 certificates unless asked
// for other key types, leaves out certificates issued through its ACME
// endpoint unless asked, and lists the newer Amazon root hierarchies only
// when asked for them alone. The connector asks for everything, in two
// passes.
var (
	allKeyTypes = []string{"RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"}
	allOrigins  = []string{"AWS_MANAGED", "ACME", "CUSTOMER_PROVIDED"}
	n2Roots     = []string{"N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"}
)

func (c *Client) ListCertificates(ctx context.Context, region string) ([]Certificate, error) {
	var out []Certificate
	seen := map[string]bool{}
	for _, roots := range [][]string{nil, n2Roots} {
		next := ""
		for page := 0; page < 100; page++ {
			req := map[string]any{"Includes": map[string]any{"keyTypes": allKeyTypes}, "CertificateKeyPairOrigins": allOrigins, "MaxItems": 1000}
			if roots != nil {
				req["RootHierarchyTypes"] = roots
			}
			if next != "" {
				req["NextToken"] = next
			}
			body, _ := json.Marshal(req)
			data, err := c.do(ctx, "POST", "acm", region, "/", nil, map[string]string{
				"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "CertificateManager.ListCertificates"}, body)
			if err != nil {
				return out, err
			}
			var r struct {
				List []Certificate `json:"CertificateSummaryList"`
				Next string        `json:"NextToken"`
			}
			if err := json.Unmarshal(data, &r); err != nil {
				return out, err
			}
			for _, x := range r.List {
				if !seen[x.ARN] {
					seen[x.ARN] = true
					x.Region = region
					out = append(out, x)
				}
			}
			if next = r.Next; next == "" {
				break
			}
		}
	}
	return out, nil
}

type Listener struct {
	ARN          string   `xml:"ListenerArn"`
	LoadBalancer string   `xml:"LoadBalancerArn"`
	Port         int      `xml:"Port"`
	Protocol     string   `xml:"Protocol"`
	SslPolicy    string   `xml:"SslPolicy"`
	Certificates []string `xml:"Certificates>member>CertificateArn"`
	LBName       string   `xml:"-"`
	Region       string   `xml:"-"`
}

func (c *Client) query(ctx context.Context, region string, v url.Values) ([]byte, error) {
	v.Set("Version", "2015-12-01")
	return c.do(ctx, "POST", "elasticloadbalancing", region, "/", nil,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, []byte(v.Encode()))
}

// Listeners lists every listener of every load balancer in the region.
func (c *Client) Listeners(ctx context.Context, region string) ([]Listener, error) {
	type lb struct {
		ARN  string `xml:"LoadBalancerArn"`
		Name string `xml:"LoadBalancerName"`
	}
	var lbs []lb
	marker := ""
	for page := 0; page < 100; page++ {
		v := url.Values{"Action": {"DescribeLoadBalancers"}, "PageSize": {"400"}}
		if marker != "" {
			v.Set("Marker", marker)
		}
		data, err := c.query(ctx, region, v)
		if err != nil {
			return nil, err
		}
		var r struct {
			Result struct {
				LBs  []lb   `xml:"LoadBalancers>member"`
				Next string `xml:"NextMarker"`
			} `xml:"DescribeLoadBalancersResult"`
		}
		if err := xml.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		lbs = append(lbs, r.Result.LBs...)
		if marker = r.Result.Next; marker == "" {
			break
		}
	}
	var out []Listener
	for _, b := range lbs {
		marker = ""
		for page := 0; page < 100; page++ {
			v := url.Values{"Action": {"DescribeListeners"}, "LoadBalancerArn": {b.ARN}, "PageSize": {"400"}}
			if marker != "" {
				v.Set("Marker", marker)
			}
			data, err := c.query(ctx, region, v)
			if err != nil {
				return out, err
			}
			var r struct {
				Result struct {
					Ls   []Listener `xml:"Listeners>member"`
					Next string     `xml:"NextMarker"`
				} `xml:"DescribeListenersResult"`
			}
			if err := xml.Unmarshal(data, &r); err != nil {
				return out, err
			}
			for _, l := range r.Result.Ls {
				l.LBName, l.Region = b.Name, region
				out = append(out, l)
			}
			if marker = r.Result.Next; marker == "" {
				break
			}
		}
	}
	return out, nil
}

type Distribution struct {
	ID         string   `xml:"Id"`
	Domain     string   `xml:"DomainName"`
	Aliases    []string `xml:"Aliases>Items>CNAME"`
	ACMCert    string   `xml:"ViewerCertificate>ACMCertificateArn"`
	MinVersion string   `xml:"ViewerCertificate>MinimumProtocolVersion"`
}

func (c *Client) Distributions(ctx context.Context) ([]Distribution, error) {
	var out []Distribution
	marker := ""
	for page := 0; page < 100; page++ {
		q := url.Values{"MaxItems": {"100"}}
		if marker != "" {
			q.Set("Marker", marker)
		}
		data, err := c.do(ctx, "GET", "cloudfront", "us-east-1", "/2020-05-31/distribution", q, nil, nil)
		if err != nil {
			return out, err
		}
		var r struct {
			Items     []Distribution `xml:"Items>DistributionSummary"`
			Truncated bool           `xml:"IsTruncated"`
			Next      string         `xml:"NextMarker"`
		}
		if err := xml.Unmarshal(data, &r); err != nil {
			return out, err
		}
		out = append(out, r.Items...)
		if !r.Truncated || r.Next == "" {
			break
		}
		marker = r.Next
	}
	return out, nil
}

func epoch(f float64) time.Time {
	if f == 0 {
		return time.Time{}
	}
	return time.Unix(int64(f), 0).UTC()
}

// Credentials returns the client's current credentials.
func (c *Client) Credentials(ctx context.Context) (Credentials, error) {
	if c.Provider != nil {
		return c.Provider(ctx)
	}
	return c.Creds, nil
}
