# Per-account bootstrap: the Terraform state bucket, GitHub's OpenID Connect
# provider, and the roles GitHub Actions assumes. Nothing here uses access
# keys; CI gets short-lived credentials scoped to one repository environment.
#
# Run once in each workload account (production, staging, lab; from Stage
# 5 EU production, eu-prod, and from Stage 6 each dedicated cell, ded-<name>)
# by a person with the break-glass permission set. State is local the first
# time; see docs/bootstrap-aws.md for moving it into the bucket this creates.
#
#   terraform init
#   terraform apply -var env=prod -var state_bucket=<name> -var image_role=true
#   terraform apply -var env=eu-prod -var region=eu-central-1 -var state_bucket=<name>
#
# The state bucket is made in var.region: an EU deployment's state stays in
# the EU (its env/eu-prod.hcl names eu-central-1, and RES-1 checks it).

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

provider "aws" {
  region = var.region
  default_tags { tags = { service = "selfcheck", purpose = "bootstrap" } }
}

variable "env" {
  description = "prod, staging, lab, eu-prod or ded-<name>: the account, and the GitHub environment it deploys from"
  type        = string
  validation {
    condition     = contains(["prod", "staging", "lab", "eu-prod"], var.env) || can(regex("^ded-[a-z0-9][a-z0-9-]{1,23}$", var.env))
    error_message = "env must be prod, staging, lab, eu-prod or ded-<name>."
  }
}

variable "region" {
  description = "Where the account's state bucket is made: the region the account deploys to"
  type        = string
  default     = "us-east-1"
  validation {
    condition     = contains(["us-east-1", "eu-central-1"], var.region)
    error_message = "Deployments exist in us-east-1 and eu-central-1 only."
  }
}

variable "github_repository" {
  type    = string
  default = "paymanprime/rotation_pqc"
}

variable "state_bucket" {
  description = "Globally unique name for this account's Terraform state bucket"
  type        = string
}

variable "image_role" {
  description = "Create the role CI uses to push images (production account only)"
  type        = bool
  default     = false
}

locals {
  # GitHub environment names, which the OIDC subject carries. A dedicated
  # cell's environment is named for the cell.
  gh_env = lookup({ prod = "production", staging = "staging", lab = "lab", "eu-prod" = "eu-production" }, var.env, var.env)
  oidc   = "token.actions.githubusercontent.com"
}

data "aws_caller_identity" "me" {}

# --- State bucket ---------------------------------------------------------------

resource "aws_s3_bucket" "state" {
  bucket = var.state_bucket
  lifecycle { prevent_destroy = true }
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.state]
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    id     = "old-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration { noncurrent_days = 90 }
  }
}

# --- GitHub OpenID Connect ------------------------------------------------------

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://${local.oidc}"
  client_id_list = ["sts.amazonaws.com"]
}

# Only workflow jobs in this repository's GitHub environment can assume the
# deploy role. The production environment requires a person's approval and
# allows only the main branch (configured in the repository settings).
resource "aws_iam_role" "deploy" {
  name                 = "deploy-${var.env}"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc}:aud" = "sts.amazonaws.com"
          "${local.oidc}:sub" = "repo:${var.github_repository}:environment:${local.gh_env}"
        }
      }
    }]
  })
}

# Terraform creates networks, load balancers, roles and alarms, so the deploy
# role is broad within its own account. What limits it is who can assume it
# (above) and the organisation's service control policy.
resource "aws_iam_role_policy_attachment" "deploy" {
  role       = aws_iam_role.deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# The image role can push to the service's image repositories and nothing
# else.
resource "aws_iam_role" "images" {
  count = var.image_role ? 1 : 0
  name  = "ci-images"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc}:aud" = "sts.amazonaws.com"
          "${local.oidc}:sub" = "repo:${var.github_repository}:environment:images"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "images" {
  count = var.image_role ? 1 : 0
  name  = "push-images"
  role  = aws_iam_role.images[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*" },
      {
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
          "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage",
          "ecr:DescribeImages",
        ]
        Resource = [
          for r in ["selfcheck", "selfcheck-alerts", "selfcheck-migrate", "selfcheck-sweep", "autopilot-app", "autopilot-scan"] :
          "arn:aws:ecr:us-east-1:${data.aws_caller_identity.me.account_id}:repository/${r}"
        ]
      },
    ]
  })
}

output "deploy_role_arn" { value = aws_iam_role.deploy.arn }
output "images_role_arn" { value = var.image_role ? aws_iam_role.images[0].arn : "" }
output "state_bucket" { value = aws_s3_bucket.state.id }
