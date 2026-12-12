# The image registry and the release-signing key, in the production
# account. CI pushes each image once; staging and production both run it by
# digest. Releases of the command-line tool are signed with an ML-DSA-65 key
# that never leaves KMS. Apply from a person's break-glass session, after
# bootstrap:
#
#   terraform init -backend-config="bucket=<production state bucket>" -backend-config="key=images/terraform.tfstate"
#   terraform apply -var staging_account_id=<id> [-var 'pull_account_ids=["<eu or cell account id>"]']

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.73" } # ML-DSA keys need 6.2 or later
  }
  backend "s3" {
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"
  default_tags { tags = { service = "selfcheck", stage = "1" } }
}

variable "staging_account_id" {
  description = "The staging account, which pulls images from this registry"
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.staging_account_id))
    error_message = "staging_account_id must be a 12-digit account ID."
  }
}

variable "pull_account_ids" {
  description = "Other accounts that run the images: EU production (Stage 5) and each dedicated cell (Stage 6)"
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for a in var.pull_account_ids : can(regex("^[0-9]{12}$", a))])
    error_message = "pull_account_ids are 12-digit account IDs."
  }
}

variable "github_repository" {
  type    = string
  default = "paymanprime/rotation_pqc"
}

# One repository per image (Dockerfile targets). The self-check repository
# keeps its Stage 0 name and resource address; the Stage 2 App's images
# are autopilot-app and autopilot-scan.
locals {
  images     = toset(["alerts", "migrate", "sweep"])
  app_images = toset(["app", "scan"])
  repos = merge({ selfcheck = aws_ecr_repository.selfcheck }, aws_ecr_repository.stage1,
  { for k, r in aws_ecr_repository.stage2 : "autopilot-${k}" => r })
}

resource "aws_ecr_repository" "selfcheck" {
  name                 = "selfcheck"
  image_tag_mutability = "IMMUTABLE" # a tag, once pushed, always names the same image
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }
}

resource "aws_ecr_repository" "stage1" {
  for_each             = local.images
  name                 = "selfcheck-${each.key}"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }
}

resource "aws_ecr_repository" "stage2" {
  for_each             = local.app_images
  name                 = "autopilot-${each.key}"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }
}

resource "aws_ecr_lifecycle_policy" "all" {
  for_each   = local.repos
  repository = each.value.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the last 100 images; rollback needs only the recent ones"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 100 }
      action       = { type = "expire" }
    }]
  })
}

resource "aws_ecr_repository_policy" "all" {
  for_each   = local.repos
  repository = each.value.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "StagingPulls" # and, from Stage 5, the EU and dedicated cells
      Effect    = "Allow"
      Principal = { AWS = [for a in concat([var.staging_account_id], var.pull_account_ids) : "arn:aws:iam::${a}:root"] }
      Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    }]
  })
}

moved {
  from = aws_ecr_lifecycle_policy.selfcheck
  to   = aws_ecr_lifecycle_policy.all["selfcheck"]
}

moved {
  from = aws_ecr_repository_policy.selfcheck
  to   = aws_ecr_repository_policy.all["selfcheck"]
}

# --- Release signing --------------------------------------------------------------

# The ML-DSA-65 key that signs SHA256SUMS of each release of the command-
# line tool (scripts/release/build.sh). Its public key is published in the
# repository (keys/) and on the site, and checked by the release workflow
# before anything is published.
resource "aws_kms_key" "release" {
  description              = "autopilot release signing (ML-DSA-65)"
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 30
  lifecycle { prevent_destroy = true }
}

resource "aws_kms_alias" "release" {
  name          = "alias/autopilot-release-mldsa65"
  target_key_id = aws_kms_key.release.key_id
}

data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

# Only the release workflow, in the "release" GitHub environment (a person
# approves each run, and only version tags may deploy to it), can sign.
resource "aws_iam_role" "release" {
  name                 = "release-signer"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:${var.github_repository}:environment:release"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "release" {
  name = "sign-releases"
  role = aws_iam_role.release.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "kms:Sign"
        Resource  = aws_kms_key.release.arn
        Condition = { StringEquals = { "kms:SigningAlgorithm" = "ML_DSA_SHAKE_256" } }
      },
      { Effect = "Allow", Action = ["kms:GetPublicKey", "kms:DescribeKey"], Resource = aws_kms_key.release.arn },
    ]
  })
}

output "repository_urls" { value = { for k, r in local.repos : k => r.repository_url } }
output "release_role_arn" { value = aws_iam_role.release.arn }
output "release_key_arn" { value = aws_kms_key.release.arn }
