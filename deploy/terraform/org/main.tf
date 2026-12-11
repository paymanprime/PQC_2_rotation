# Run once from the management account by a person with the break-glass role.
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
  backend "s3" {
    bucket       = "autopilot-tfstate-mgmt"
    key          = "org/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true # S3-native locking (Terraform 1.10+, GA in 1.11); no DynamoDB table
  }
}

provider "aws" { region = "us-east-1" }

resource "aws_organizations_organization" "this" {
  feature_set          = "ALL"
  enabled_policy_types = ["SERVICE_CONTROL_POLICY"]
}

resource "aws_organizations_organizational_unit" "workloads" {
  name      = "workloads"
  parent_id = aws_organizations_organization.this.roots[0].id
}

locals {
  accounts = {
    production = "aws+production@example.com"
    staging    = "aws+staging@example.com"
    lab        = "aws+lab@example.com" # empty until Stage 1
  }
}

resource "aws_organizations_account" "workload" {
  for_each          = local.accounts
  name              = each.key
  email             = each.value
  parent_id         = aws_organizations_organizational_unit.workloads.id
  close_on_deletion = false
  lifecycle { prevent_destroy = true }
}

resource "aws_organizations_policy" "guardrails" {
  name    = "workload-guardrails"
  type    = "SERVICE_CONTROL_POLICY"
  content = file("${path.module}/scp.json")
}

resource "aws_organizations_policy_attachment" "workloads" {
  policy_id = aws_organizations_policy.guardrails.id
  target_id = aws_organizations_organizational_unit.workloads.id
}
