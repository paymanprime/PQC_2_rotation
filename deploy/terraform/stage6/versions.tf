# Stage 6 starts as a copy of stage5 and replaces it: it uses the same state,
# so applying it changes the running Stage 5 service in place. It adds the
# cell (a dedicated cell, ded-<name>, is this same configuration for one
# customer, applied in its own AWS account with its own state, network,
# database, keys and lab), the tags that name it, and the worker's two
# cross-account grants for customer-managed keys and audit exports
# (enterprise.tf). stage5/ stays as the record of what Stage 5 ran.
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 6.73" }
    random = { source = "hashicorp/random", version = "~> 3.7" }
  }
  # Partial configuration: scripts/rollout.sh passes the environment's
  # backend file (env/<env>.hcl: key and region, so an EU deployment keeps
  # its state in the EU) and the bucket,
  #   terraform init -backend-config=env/prod.hcl -backend-config="bucket=<state bucket>"
  # State is locked with S3's native lock file (Terraform 1.11+).
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region
  default_tags { tags = { service = "selfcheck", env = var.env, stage = "6", region = var.region_code, cell = local.cell } }
}

# Every resource is placed by var.region; check.py (RES-1) fails on a
# region written into any other file, and on an environment whose state,
# region and region code disagree.
variable "region" {
  type    = string
  default = "us-east-1"
  validation {
    condition     = contains(["us-east-1", "eu-central-1"], var.region)
    error_message = "Deployments exist in us-east-1 and eu-central-1 only."
  }
}

variable "region_code" {
  description = "The region as the app and the database name it: us or eu"
  type        = string
  default     = "us"
  validation {
    condition     = contains(["us", "eu"], var.region_code)
    error_message = "region_code is us or eu."
  }
}

# Stage 6: a cell is one deployment. The shared cells are the regions, us
# and eu; a dedicated cell (ded-<name>) is the same configuration for one
# customer, in either region. The app and the database know the deployment
# by its cell (AUTOPILOT_REGION; tenant.region since migration 008), and
# check.py (RES-1) requires a dedicated cell's environment file, state key
# and cell name to agree.
variable "cell" {
  description = "Empty for the shared cell of the region, or ded-<name> for a dedicated cell"
  type        = string
  default     = ""
  validation {
    condition     = var.cell == "" || can(regex("^ded-[a-z0-9][a-z0-9-]{1,23}$", var.cell))
    error_message = "cell is empty (the shared cell of the region) or ded-<name>."
  }
}

locals {
  cell = var.cell == "" ? var.region_code : var.cell
}

# ARNs are built from the partition, so the same configuration is a starting
# point in another partition (the AWS European Sovereign Cloud is aws-eusc);
# RES-1 fails on a written-in "arn:aws:".
data "aws_partition" "this" {}
