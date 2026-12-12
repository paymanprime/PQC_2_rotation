// Package controls holds the SOC 2 control catalogue for the Type I
// report (S4.5): each control, the 2017 Trust Services Criteria it
// supports, its owner and where its evidence comes from. Checks that can
// be automated run in CI (scripts/controls/check.py over Terraform); the
// rest are evidenced by records the compliance tool collects.
package controls

type Control struct {
	ID       string
	TSC      []string
	Area     string
	Control  string
	Owner    string
	Evidence string
	Auto     bool // checked in CI
}

var Catalogue = []Control{
	{"ACC-1", []string{"CC6.1", "CC6.2", "CC6.3"}, "Access", "Single sign-on with hardware keys; no standing production access; quarterly access review recorded", "B", "Identity provider export; review record", false},
	{"IAM-1", []string{"CC6.3"}, "Access", "No IAM policy allows every action on every resource", "B", "check.py over Terraform", true},
	{"CHG-1", []string{"CC8.1"}, "Change management", "Every change by reviewed pull request; CI gates; production deploys approved in GitHub Environments", "B", "GitHub branch protection and deployment history", false},
	{"LOG-1", []string{"CC7.2"}, "Logging", "Multi-region audit trail with file validation, KMS-encrypted, kept 400 days under Object Lock", "B", "check.py; CloudTrail digest files", true},
	{"LOG-2", []string{"CC7.2"}, "Logging", "Every log group has a retention period", "B", "check.py", true},
	{"VUL-1", []string{"CC7.1"}, "Vulnerability management", "Dependency and image scanning on every build; fix times by severity; penetration test", "B", "CI logs (govulncheck); test report; S4.6 tickets", false},
	{"NET-1", []string{"CC6.6"}, "Network", "Only load balancers face the internet, on 443 (80 redirects); databases and services have no public address", "B", "check.py", true},
	{"NET-2", []string{"CC6.7"}, "Encryption in transit", "TLS listeners use post-quantum policies; the runner endpoint terminates TLS 1.3 itself", "A", "check.py; self-check of our own endpoints", true},
	{"ENC-1", []string{"CC6.1"}, "Encryption at rest", "Databases and buckets encrypted; per-environment KMS keys", "A", "check.py", true},
	{"ENC-2", []string{"CC6.1"}, "Encryption at rest", "Symmetric KMS keys rotate yearly", "A", "check.py", true},
	{"BAK-1", []string{"A1.2"}, "Backups", "Seven days of point-in-time recovery; deletion protection", "B", "check.py", true},
	{"BAK-2", []string{"A1.3"}, "Recovery", "A restore test each quarter, recorded", "B", "Restore log", false},
	{"INC-1", []string{"CC7.3", "CC7.4", "CC7.5"}, "Incident response", "Written plan, on-call rota, one tabletop exercise before fieldwork", "A", "Plan; exercise notes", false},
	{"VEN-1", []string{"CC9.2"}, "Vendors", "Sub-processor list including model providers and their data terms", "Product lead", "Vendor register", false},
	{"PEO-1", []string{"CC1.4"}, "People", "Background checks, security training, acceptable-use policy", "Product lead", "HR records", false},
	{"EVD-1", []string{"CC7.2"}, "Evidence integrity", "Customer evidence is hash-chained in the database and its heads signed daily (P-384 and ML-DSA-65)", "A", "evidence_head table; verify.py", false},
	{"ACC-2", []string{"CC6.2", "CC6.3"}, "Access", "A leaver's access is removed within one day of leaving (Stage 5: first hires)", "B", "Identity provider and AWS IAM Identity Center logs", false},
	{"RES-1", []string{"C1.1"}, "Data residency", "A tenant's data stays in its region: one deployment per region, no region written into the code, region fixed at tenant creation", "B", "check.py; tenant_region_fixed trigger", true},
	{"SUP-1", []string{"CC6.1", "CC7.2"}, "Access", "Every access by the product's staff to a tenant's data is recorded in that tenant's audit log, with a ticket (Stage 6)", "B", "audit_event rows with action support.access", false},
}
