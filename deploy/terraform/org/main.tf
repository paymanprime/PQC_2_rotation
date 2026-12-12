# The AWS organisation: workload accounts, guardrails, the organisation-wide
# audit trail and the staff permission sets. Run from the management account
# by a person with the break-glass role; nothing here runs from CI.
#
#   terraform init -backend-config="bucket=<management state bucket>" -backend-config="key=org/terraform.tfstate"
#   terraform apply -var 'account_emails={production="...",staging="...",lab="..."}'
#
# From Stage 5 an account may deploy to the EU: name it in account_regions
# (e.g. account_emails adds eu-production and account_regions is
# {eu-production="eu-central-1"}). It goes into its own organisational unit,
# whose guardrail allows eu-central-1 instead of us-east-1. Dedicated cells
# (Stage 6) are more accounts in account_emails, in either region.
#
# IAM Identity Center must be enabled once in the console first (it cannot be
# enabled through the API); the permission sets below then attach to it.

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
  backend "s3" {
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true # S3-native locking (Terraform 1.10+, GA in 1.11); no DynamoDB table
  }
}

provider "aws" { region = "us-east-1" }

variable "account_emails" {
  description = "Root e-mail address for each workload account (each must be unique)"
  type        = map(string)
  validation {
    condition     = alltrue([for k in ["production", "staging", "lab"] : contains(keys(var.account_emails), k)])
    error_message = "account_emails needs production, staging and lab."
  }
}

variable "account_regions" {
  description = "The region each workload account deploys to, by its key in account_emails; unlisted accounts use us-east-1"
  type        = map(string)
  default     = {}
  validation {
    condition     = alltrue([for r in values(var.account_regions) : contains(["us-east-1", "eu-central-1"], r)])
    error_message = "Workload accounts deploy to us-east-1 or eu-central-1."
  }
}

locals {
  account_region = { for k, _ in var.account_emails : k => lookup(var.account_regions, k, "us-east-1") }
  eu             = contains(values(local.account_region), "eu-central-1")
  # The one-region guardrail, per region. An account outside us-east-1
  # still pulls the service's images from the registry there, so it may
  # read ECR in any region; nothing else.
  scp = {
    for r in ["us-east-1", "eu-central-1"] : r => templatefile("${path.module}/scp.json.tftpl", {
      region         = r
      registry_reads = r == "us-east-1" ? [] : ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    })
  }
}

variable "trail_bucket" {
  description = "Globally unique name for the organisation trail's S3 bucket"
  type        = string
}

variable "sso_assignments" {
  description = "Identity Center group IDs per permission set: readonly, engineer, breakglass"
  type        = map(list(string))
  default     = { readonly = [], engineer = [], breakglass = [] }
}

resource "aws_organizations_organization" "this" {
  feature_set          = "ALL"
  enabled_policy_types = ["SERVICE_CONTROL_POLICY"]
  aws_service_access_principals = [
    "cloudtrail.amazonaws.com", # organisation trail
    "sso.amazonaws.com",        # IAM Identity Center
  ]
}

resource "aws_organizations_organizational_unit" "workloads" {
  name      = "workloads"
  parent_id = aws_organizations_organization.this.roots[0].id
}

resource "aws_organizations_organizational_unit" "workloads_eu" {
  count     = local.eu ? 1 : 0
  name      = "workloads-eu"
  parent_id = aws_organizations_organization.this.roots[0].id
}

resource "aws_organizations_account" "workload" {
  for_each          = var.account_emails # production, staging, lab (empty until Stage 1); eu-production and cells later
  name              = each.key
  email             = each.value
  parent_id         = local.account_region[each.key] == "eu-central-1" ? aws_organizations_organizational_unit.workloads_eu[0].id : aws_organizations_organizational_unit.workloads.id
  close_on_deletion = false
  lifecycle { prevent_destroy = true }
}

resource "aws_organizations_policy" "guardrails" {
  name    = "workload-guardrails"
  type    = "SERVICE_CONTROL_POLICY"
  content = local.scp["us-east-1"]
}

resource "aws_organizations_policy_attachment" "workloads" {
  policy_id = aws_organizations_policy.guardrails.id
  target_id = aws_organizations_organizational_unit.workloads.id
}

resource "aws_organizations_policy" "guardrails_eu" {
  count   = local.eu ? 1 : 0
  name    = "workload-guardrails-eu"
  type    = "SERVICE_CONTROL_POLICY"
  content = local.scp["eu-central-1"]
}

resource "aws_organizations_policy_attachment" "workloads_eu" {
  count     = local.eu ? 1 : 0
  policy_id = aws_organizations_policy.guardrails_eu[0].id
  target_id = aws_organizations_organizational_unit.workloads_eu[0].id
}

# --- Organisation trail -----------------------------------------------------------
# Every account's management events go to one bucket in the management
# account. The guardrails forbid workload accounts to stop or change it.

data "aws_caller_identity" "me" {}

resource "aws_s3_bucket" "trail" {
  bucket = var.trail_bucket
  lifecycle { prevent_destroy = true }
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource = [
          "${aws_s3_bucket.trail.arn}/AWSLogs/${data.aws_caller_identity.me.account_id}/*",
          "${aws_s3_bucket.trail.arn}/AWSLogs/${aws_organizations_organization.this.id}/*",
        ]
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
      {
        Sid       = "TLSOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.trail.arn, "${aws_s3_bucket.trail.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.trail]
}

resource "aws_cloudtrail" "org" {
  name                          = "organization"
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.trail]
}

# --- Staff permission sets ------------------------------------------------------------
# People sign in through IAM Identity Center with hardware security keys
# (configured in Identity Center's MFA settings). Engineers can change
# staging and only read production; break-glass use is rare and reviewed.

data "aws_ssoadmin_instances" "this" {}

locals {
  sso_instance = tolist(data.aws_ssoadmin_instances.this.arns)[0]
  permission_sets = {
    readonly   = { policy = "arn:aws:iam::aws:policy/ReadOnlyAccess", hours = 8 }
    engineer   = { policy = "arn:aws:iam::aws:policy/PowerUserAccess", hours = 8 }
    breakglass = { policy = "arn:aws:iam::aws:policy/AdministratorAccess", hours = 1 }
  }
  # Which permission sets each group gets in which account.
  grants = merge([
    for set, accounts in {
      readonly   = keys(var.account_emails) # every account, the EU and cells included
      engineer   = ["staging", "lab"]
      breakglass = keys(var.account_emails)
      } : merge([
        for acct in accounts : {
          for g in lookup(var.sso_assignments, set, []) : "${set}/${acct}/${g}" => { set = set, account = acct, group = g }
        }
    ]...)
  ]...)
}

resource "aws_ssoadmin_permission_set" "this" {
  for_each         = local.permission_sets
  name             = each.key
  instance_arn     = local.sso_instance
  session_duration = "PT${each.value.hours}H"
}

resource "aws_ssoadmin_managed_policy_attachment" "this" {
  for_each           = local.permission_sets
  instance_arn       = local.sso_instance
  permission_set_arn = aws_ssoadmin_permission_set.this[each.key].arn
  managed_policy_arn = each.value.policy
}

resource "aws_ssoadmin_account_assignment" "this" {
  for_each           = local.grants
  instance_arn       = local.sso_instance
  permission_set_arn = aws_ssoadmin_permission_set.this[each.value.set].arn
  principal_type     = "GROUP"
  principal_id       = each.value.group
  target_type        = "AWS_ACCOUNT"
  target_id          = aws_organizations_account.workload[each.value.account].id
}

output "account_ids" { value = { for k, a in aws_organizations_account.workload : k => a.id } }
