package fakeaws

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Package fakeaws answers like the four services, with response shapes taken from
// botocore's service models, and enforces what the connector relies on:
// signed requests scoped to the right service and region, the external
// identifier on AssumeRole, the session token afterwards, and ACM's
// default filters (RSA_2048 only; N2 hierarchies only when asked).
func New() *Server {
	s := &Server{Roles: map[string]string{}, Objects: map[string][]byte{}, Keys: map[string]*rsa.PrivateKey{}, ECKeys: map[string]*ecdsa.PrivateKey{}, MLDSAKeys: map[string]*mldsa.PrivateKey{}, Buckets: map[string]map[string][]byte{}, CustomerKeys: map[string]*CustomerKey{}, tasks: map[string]*fakeTask{}, token: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// Server is the fake. Roles maps a role ARN to the external identifier its
// trust policy requires.
type Server struct {
	*httptest.Server
	mu    sync.Mutex
	Roles map[string]string
	Calls []string
	// S3 objects by key, served at /s3/<key> (signatures are tested
	// separately against botocore).
	Objects map[string][]byte
	// Run executes a task's container with its environment and returns
	// the exit code; ECS tasks run it in the background.
	Run func(env map[string]string) int
	// Keys are KMS signing keys by key id; the private half never leaves
	// the fake, as with a key imported into KMS.
	Keys map[string]*rsa.PrivateKey
	// ECKeys are ECC_NIST_P384 signing keys (the runner CA).
	ECKeys map[string]*ecdsa.PrivateKey
	// MLDSAKeys are ML_DSA_65 signing keys (the runner CA from Stage 3).
	MLDSAKeys map[string]*mldsa.PrivateKey
	// Buckets are customers' buckets (load-balancer connection logs),
	// served path-style to the assumed role: /<bucket>/<key>, and
	// /<bucket>?list-type=2 for listings.
	Buckets map[string]map[string][]byte
	// CustomerKeys are symmetric KMS keys in customers' accounts (Stage 6),
	// by key ARN, each with the key policy's tenant condition.
	CustomerKeys map[string]*CustomerKey
	tasks        map[string]*fakeTask
	token        map[string]string
}

// CustomerKey is a customer's KMS key as its policy lets the product use
// it: GenerateDataKey and Decrypt, only with the encryption context
// {tenant: Tenant, purpose: …} and no other keys.
type CustomerKey struct {
	Tenant   string
	Disabled bool // the customer disabled the key
	Denied   bool // the customer removed the policy statement
	secret   [32]byte
	Uses     int
}

type fakeTask struct {
	arn    string
	status string
	exit   *int
}

// ObjectURL stands in for a presigned URL in tests.
func (s *Server) ObjectURL(key string) string { return s.Server.URL + "/s3/" + key }

func (s *Server) Trust(role, externalID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Roles[role] = externalID
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	{
		auth := r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		scope := func(service, region string) bool {
			return strings.Contains(auth, "/"+region+"/"+service+"/aws4_request")
		}
		assumed := r.Header.Get("X-Amz-Security-Token") == "session-token-1"
		switch {
		case strings.HasPrefix(r.URL.Path, "/s3/"):
			key := strings.TrimPrefix(r.URL.Path, "/s3/")
			s.mu.Lock()
			defer s.mu.Unlock()
			if r.Method == "PUT" {
				s.Objects[key] = body
				return
			}
			b, ok := s.Objects[key]
			if !ok {
				http.Error(w, "NoSuchKey", 404)
				return
			}
			w.Write(b)
		case scope("s3", "eu-west-1") || scope("s3", "us-east-1"):
			s.bucket(w, r, assumed)
		case r.Header.Get("X-Amz-Target") == "TrentService.GetPublicKey":
			var in struct {
				KeyID string `json:"KeyId"`
			}
			json.Unmarshal(body, &in)
			s.mu.Lock()
			var pub any
			if k, ok := s.ECKeys[in.KeyID]; ok {
				pub = &k.PublicKey
			} else if k, ok := s.MLDSAKeys[in.KeyID]; ok {
				pub = k.PublicKey()
			} else if k, ok := s.Keys[in.KeyID]; ok {
				pub = &k.PublicKey
			}
			s.Calls = append(s.Calls, "kms:GetPublicKey "+in.KeyID)
			s.mu.Unlock()
			if pub == nil || !strings.Contains(auth, "/kms/aws4_request") {
				http.Error(w, `{"__type":"NotFoundException"}`, 400)
				return
			}
			der, _ := x509.MarshalPKIXPublicKey(pub)
			json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyID, "PublicKey": der})
		case r.Header.Get("X-Amz-Target") == "TrentService.GenerateDataKey" || r.Header.Get("X-Amz-Target") == "TrentService.Decrypt":
			s.customerKey(w, r.Header.Get("X-Amz-Target"), auth, body)
		case r.Header.Get("X-Amz-Target") == "TrentService.Sign":
			var in struct {
				KeyID            string `json:"KeyId"`
				Message          []byte
				MessageType      string
				SigningAlgorithm string
			}
			json.Unmarshal(body, &in)
			s.mu.Lock()
			k, ok := s.Keys[in.KeyID]
			ek, eok := s.ECKeys[in.KeyID]
			mk, mok := s.MLDSAKeys[in.KeyID]
			s.Calls = append(s.Calls, "kms:Sign "+in.KeyID)
			s.mu.Unlock()
			if mok && strings.Contains(auth, "/kms/aws4_request") && in.MessageType == "RAW" && in.SigningAlgorithm == "ML_DSA_SHAKE_256" && len(in.Message) <= 4096 {
				sig, _ := mk.Sign(rand.Reader, in.Message, &mldsa.Options{})
				json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyID, "Signature": sig, "SigningAlgorithm": in.SigningAlgorithm})
				return
			}
			if eok && strings.Contains(auth, "/kms/aws4_request") && in.MessageType == "DIGEST" && in.SigningAlgorithm == "ECDSA_SHA_384" && len(in.Message) == 48 {
				sig, _ := ecdsa.SignASN1(rand.Reader, ek, in.Message) // KMS returns DER-encoded ECDSA signatures
				json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyID, "Signature": sig, "SigningAlgorithm": in.SigningAlgorithm})
				return
			}
			if !ok || !strings.Contains(auth, "/kms/aws4_request") || in.MessageType != "DIGEST" || in.SigningAlgorithm != "RSASSA_PKCS1_V1_5_SHA_256" || len(in.Message) != 32 {
				http.Error(w, `{"__type":"AccessDeniedException"}`, 400)
				return
			}
			sig, _ := rsa.SignPKCS1v15(nil, k, crypto.SHA256, in.Message)
			json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyID, "Signature": sig, "SigningAlgorithm": in.SigningAlgorithm})
		case strings.HasPrefix(r.Header.Get("X-Amz-Target"), "AmazonEC2ContainerServiceV20141113."):
			s.ecs(w, strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "AmazonEC2ContainerServiceV20141113."), body)
		case r.URL.Path == "/" && strings.Contains(string(body), "Action=AssumeRole"):
			form, _ := url.ParseQuery(string(body))
			s.mu.Lock()
			want, ok := s.Roles[form.Get("RoleArn")]
			s.Calls = append(s.Calls, "AssumeRole "+form.Get("RoleArn"))
			s.mu.Unlock()
			if !scope("sts", "us-east-1") || !ok || form.Get("ExternalId") != want {
				http.Error(w, "<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>", 403)
				return
			}
			fmt.Fprint(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>
<AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>s3cr3t</SecretAccessKey><SessionToken>session-token-1</SessionToken>
<Expiration>2027-01-20T10:45:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
		case r.Header.Get("X-Amz-Target") == "CertificateManager.ListCertificates":
			if !scope("acm", "eu-west-1") && !scope("acm", "us-east-1") || !assumed {
				http.Error(w, "{}", 403)
				return
			}
			var req struct {
				Includes struct{ KeyTypes []string } `json:"Includes"`
				Roots    []string                    `json:"RootHierarchyTypes"`
				Origins  []string                    `json:"CertificateKeyPairOrigins"`
			}
			json.Unmarshal(body, &req)
			all := []map[string]any{
				{"CertificateArn": "arn:aws:acm:eu-west-1:111122223333:certificate/p256", "DomainName": "api.example.com", "KeyAlgorithm": "EC-prime256v1", "Type": "AMAZON_ISSUED", "InUse": true, "NotBefore": 1764547200, "NotAfter": 1780704000, "CertificateKeyPairOrigin": "AWS_MANAGED"},
				{"CertificateArn": "arn:aws:acm:eu-west-1:111122223333:certificate/rsa", "DomainName": "www.example.com", "KeyAlgorithm": "RSA-2048", "Type": "AMAZON_ISSUED", "InUse": true, "CertificateKeyPairOrigin": "AWS_MANAGED"},
				{"CertificateArn": "arn:aws:acm:eu-west-1:111122223333:certificate/acme", "DomainName": "k8s.example.com", "KeyAlgorithm": "EC-prime256v1", "Type": "AMAZON_ISSUED", "InUse": false, "CertificateKeyPairOrigin": "ACME"},
			}
			priv := map[string]any{"CertificateArn": "arn:aws:acm:eu-west-1:111122223333:certificate/private", "DomainName": "internal.example", "KeyAlgorithm": "EC_prime256v1", "Type": "PRIVATE"}
			all = append(all, priv)
			n2 := map[string]any{"CertificateArn": "arn:aws:acm:eu-west-1:111122223333:certificate/n2", "DomainName": "n2.example.com", "KeyAlgorithm": "EC-secp384r1", "Type": "AMAZON_ISSUED"}
			var list []map[string]any
			if len(req.Roots) > 0 {
				list = append(list, n2)
			} else {
				for _, c := range all {
					alg := strings.ReplaceAll(c["KeyAlgorithm"].(string), "-", "_")
					keyOK := slices.Contains(req.Includes.KeyTypes, alg) || (len(req.Includes.KeyTypes) == 0 && alg == "RSA_2048")
					originOK := c["CertificateKeyPairOrigin"] != "ACME" || slices.Contains(req.Origins, "ACME")
					if keyOK && originOK {
						list = append(list, c)
					}
				}
			}
			if strings.Contains(auth, "/us-east-1/") {
				list = nil
			}
			json.NewEncoder(w).Encode(map[string]any{"CertificateSummaryList": list})
		case strings.Contains(string(body), "Action=DescribeLoadBalancers"):
			if !scope("elasticloadbalancing", "eu-west-1") && !scope("elasticloadbalancing", "us-east-1") || !assumed {
				http.Error(w, "<ErrorResponse/>", 403)
				return
			}
			if strings.Contains(auth, "/us-east-1/") {
				fmt.Fprint(w, `<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers/></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`)
				return
			}
			if !strings.Contains(string(body), "Marker=") {
				fmt.Fprint(w, `<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers><member>
<LoadBalancerArn>arn:alb</LoadBalancerArn><LoadBalancerName>main</LoadBalancerName><Type>application</Type></member></LoadBalancers>
<NextMarker>page2</NextMarker></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`)
				return
			}
			fmt.Fprint(w, `<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers><member>
<LoadBalancerArn>arn:nlb</LoadBalancerArn><LoadBalancerName>tcp</LoadBalancerName><Type>network</Type></member></LoadBalancers>
</DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`)
		case strings.Contains(string(body), "Action=DescribeListeners"):
			lb := "alb"
			if strings.Contains(string(body), "arn%3Anlb") {
				lb = "nlb"
			}
			if lb == "alb" {
				fmt.Fprint(w, `<DescribeListenersResponse><DescribeListenersResult><Listeners>
<member><ListenerArn>arn:l1</ListenerArn><Port>443</Port><Protocol>HTTPS</Protocol><SslPolicy>ELBSecurityPolicy-TLS13-1-2-Res-2021-06</SslPolicy>
<Certificates><member><CertificateArn>arn:aws:acm:eu-west-1:111122223333:certificate/p256</CertificateArn></member></Certificates></member>
<member><ListenerArn>arn:l2</ListenerArn><Port>80</Port><Protocol>HTTP</Protocol></member>
</Listeners></DescribeListenersResult></DescribeListenersResponse>`)
				return
			}
			fmt.Fprint(w, `<DescribeListenersResponse><DescribeListenersResult><Listeners>
<member><ListenerArn>arn:l3</ListenerArn><Port>8443</Port><Protocol>TLS</Protocol><SslPolicy>ELBSecurityPolicy-TLS13-1-3-PQ-2025-09</SslPolicy></member>
</Listeners></DescribeListenersResult></DescribeListenersResponse>`)
		case r.URL.Path == "/2020-05-31/distribution":
			if !scope("cloudfront", "us-east-1") || !assumed {
				http.Error(w, "<Error/>", 403)
				return
			}
			fmt.Fprint(w, `<DistributionList><Marker></Marker><MaxItems>100</MaxItems><IsTruncated>false</IsTruncated><Quantity>1</Quantity><Items>
<DistributionSummary><Id>E2EXAMPLE</Id><DomainName>d111.cloudfront.net</DomainName><Aliases><Quantity>1</Quantity><Items><CNAME>cdn.example.com</CNAME></Items></Aliases>
<ViewerCertificate><ACMCertificateArn>arn:aws:acm:us-east-1:111122223333:certificate/cdn</ACMCertificateArn><MinimumProtocolVersion>TLSv1.2_2021</MinimumProtocolVersion></ViewerCertificate>
</DistributionSummary></Items></DistributionList>`)
		default:
			http.Error(w, "unknown "+r.URL.String(), 400)
		}
	}
}

// ecs enforces what the sandbox relies on: Fargate, no public address, no
// task-role override, one container override with environment only, and a
// client token that makes a retried RunTask return the same task.
func (s *Server) ecs(w http.ResponseWriter, op string, body []byte) {
	var in struct {
		LaunchType           string `json:"launchType"`
		ClientToken          string `json:"clientToken"`
		NetworkConfiguration struct {
			Awsvpc struct {
				Subnets        []string `json:"subnets"`
				AssignPublicIP string   `json:"assignPublicIp"`
			} `json:"awsvpcConfiguration"`
		} `json:"networkConfiguration"`
		Overrides map[string]json.RawMessage `json:"overrides"`
		Tasks     []string                   `json:"tasks"`
		Task      string                     `json:"task"`
	}
	json.Unmarshal(body, &in)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "ecs:"+op)
	switch op {
	case "RunTask":
		var co []struct {
			Name        string
			Environment []struct{ Name, Value string }
			Command     []string
		}
		json.Unmarshal(in.Overrides["containerOverrides"], &co)
		_, role := in.Overrides["taskRoleArn"]
		_, exec := in.Overrides["executionRoleArn"]
		if in.LaunchType != "FARGATE" || in.NetworkConfiguration.Awsvpc.AssignPublicIP != "DISABLED" || len(in.NetworkConfiguration.Awsvpc.Subnets) == 0 ||
			role || exec || len(co) != 1 || co[0].Command != nil || in.ClientToken == "" {
			http.Error(w, `{"__type":"InvalidParameterException"}`, 400)
			return
		}
		if arn, ok := s.token[in.ClientToken]; ok {
			json.NewEncoder(w).Encode(map[string]any{"tasks": []map[string]any{{"taskArn": arn, "lastStatus": s.tasks[arn].status}}})
			return
		}
		env := map[string]string{}
		for _, e := range co[0].Environment {
			env[e.Name] = e.Value
		}
		arn := fmt.Sprintf("arn:aws:ecs:us-east-1:999988887777:task/scan/%d", len(s.tasks)+1)
		t := &fakeTask{arn: arn, status: "PROVISIONING"}
		s.tasks[arn], s.token[in.ClientToken] = t, arn
		go func() {
			code := s.Run(env)
			s.mu.Lock()
			t.status, t.exit = "STOPPED", &code
			s.mu.Unlock()
		}()
		json.NewEncoder(w).Encode(map[string]any{"tasks": []map[string]any{{"taskArn": arn, "lastStatus": t.status}}})
	case "DescribeTasks":
		var out []map[string]any
		for _, a := range in.Tasks {
			if t, ok := s.tasks[a]; ok {
				c := map[string]any{"name": "scan"}
				if t.exit != nil {
					c["exitCode"] = *t.exit
				}
				out = append(out, map[string]any{"taskArn": a, "lastStatus": t.status, "containers": []any{c}})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"tasks": out})
	case "StopTask":
		if t, ok := s.tasks[in.Task]; ok {
			t.status = "STOPPED"
		}
		json.NewEncoder(w).Encode(map[string]any{})
	default:
		http.Error(w, "{}", 400)
	}
}

// TaskCount is the number of tasks started.
func (s *Server) TaskCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.tasks) }

// PutObject adds an object to a customer's bucket, as AWS's log delivery would.
func (s *Server) PutObject(bucket, key string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Buckets[bucket] == nil {
		s.Buckets[bucket] = map[string][]byte{}
	}
	s.Buckets[bucket][key] = b
}

func (s *Server) bucket(w http.ResponseWriter, r *http.Request, assumed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	b, ok := s.Buckets[name]
	if !assumed || r.Header.Get("X-Amz-Content-Sha256") == "" {
		http.Error(w, "<Error><Code>AccessDenied</Code></Error>", 403)
		return
	}
	if !ok {
		http.Error(w, "<Error><Code>NoSuchBucket</Code></Error>", 404)
		return
	}
	s.Calls = append(s.Calls, "s3:"+r.Method+" "+name+"/"+key+"?"+r.URL.RawQuery)
	if key != "" {
		v, ok := b[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", 404)
			return
		}
		w.Write(v)
		return
	}
	q := r.URL.Query()
	var keys []string
	for k := range b {
		if strings.HasPrefix(k, q.Get("prefix")) && k > q.Get("start-after") && k > q.Get("continuation-token") {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	max, _ := strconv.Atoi(q.Get("max-keys"))
	if max <= 0 || max > 1000 {
		max = 1000
	}
	truncated := len(keys) > max
	if truncated {
		keys = keys[:max]
	}
	var out strings.Builder
	out.WriteString(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	for _, k := range keys {
		fmt.Fprintf(&out, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", k, len(b[k]))
	}
	fmt.Fprintf(&out, "<IsTruncated>%v</IsTruncated>", truncated)
	if truncated {
		fmt.Fprintf(&out, "<NextContinuationToken>%s</NextContinuationToken>", keys[len(keys)-1])
	}
	out.WriteString("</ListBucketResult>")
	w.Write([]byte(out.String()))
}

// NewCustomerKey adds a customer's key for one tenant.
func (s *Server) NewCustomerKey(arn, tenant string) *CustomerKey {
	k := &CustomerKey{Tenant: tenant}
	rand.Read(k.secret[:])
	s.mu.Lock()
	s.CustomerKeys[arn] = k
	s.mu.Unlock()
	return k
}

// customerKey answers GenerateDataKey (AES_256) and Decrypt as KMS does,
// with the key policy's conditions: the wrapped key is bound to the key
// and the encryption context, and Decrypt names the key.
func (s *Server) customerKey(w http.ResponseWriter, target, auth string, body []byte) {
	var in struct {
		KeyID             string `json:"KeyId"`
		KeySpec           string
		CiphertextBlob    []byte
		EncryptionContext map[string]string
	}
	json.Unmarshal(body, &in)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls = append(s.Calls, "kms:"+strings.TrimPrefix(target, "TrentService.")+" "+in.KeyID)
	k, ok := s.CustomerKeys[in.KeyID]
	fail := func(t string) { http.Error(w, `{"__type":"`+t+`","message":"fake"}`, 400) }
	switch {
	case !ok:
		fail("NotFoundException")
		return
	case !strings.Contains(auth, "/kms/aws4_request"):
		fail("InvalidSignatureException")
		return
	case k.Disabled:
		fail("DisabledException")
		return
	case k.Denied || len(in.EncryptionContext) != 2 || in.EncryptionContext["tenant"] != k.Tenant || in.EncryptionContext["purpose"] == "":
		fail("AccessDeniedException")
		return
	}
	k.Uses++
	aad := []byte(in.KeyID + "\x00" + in.EncryptionContext["tenant"] + "\x00" + in.EncryptionContext["purpose"])
	block, _ := aes.NewCipher(k.secret[:])
	g, _ := cipher.NewGCM(block)
	if target == "TrentService.GenerateDataKey" {
		if in.KeySpec != "AES_256" {
			fail("ValidationException")
			return
		}
		pt := make([]byte, 32)
		rand.Read(pt)
		nonce := make([]byte, g.NonceSize())
		rand.Read(nonce)
		json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyID, "Plaintext": pt, "CiphertextBlob": g.Seal(nonce, nonce, pt, aad)})
		return
	}
	if len(in.CiphertextBlob) < g.NonceSize() {
		fail("InvalidCiphertextException")
		return
	}
	pt, err := g.Open(nil, in.CiphertextBlob[:g.NonceSize()], in.CiphertextBlob[g.NonceSize():], aad)
	if err != nil {
		fail("InvalidCiphertextException")
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyID, "Plaintext": pt})
}
