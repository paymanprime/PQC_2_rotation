// Package awsconn is the AWS side of the platform: the read-only connector
// that assumes the role a customer created for us (with an external
// identifier unique to the tenant) and lists ACM certificates,
// load-balancer listeners and CloudFront distributions, and the calls the
// worker makes for itself (KMS Sign for the GitHub App key, ECS RunTask for
// scans). It uses only the standard library; requests are signed by
// internal/awssig.
package awsconn

import "github.com/paymanprime/rotation_pqc/internal/awssig"

// Credentials and signing come from internal/awssig, the one signer in the
// repository, checked against botocore.
type Credentials = awssig.Credentials

// Sign is awssig.Sign.
var Sign = awssig.Sign
