# Stage 5 starts as a copy of stage4 and replaces it: it uses the same state,
# so applying it changes the running Stage 4 service in place. It makes the
# region a variable (one deployment per region: us-east-1, and eu-central-1
# when a contract needs it), builds every ARN from the partition, moves the
# state bucket's region into each environment's backend file, and adds the
# data keys, the region settings and the directory key the app reads
# (stage5.tf). stage4/ stays as the record of what Stage 4 ran.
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
  default_tags { tags = { service = "selfcheck", env = var.env, stage = "5", region = var.region_code } }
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

# ARNs are built from the partition, so the same configuration is a starting
# point in another partition (the AWS European Sovereign Cloud is aws-eusc);
# RES-1 fails on a written-in "arn:aws:".
data "aws_partition" "this" {}
