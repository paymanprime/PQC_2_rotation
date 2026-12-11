# Stage 3 starts as a copy of stage2 and replaces it: it uses the same state,
# so applying it changes the running Stage 2 service in place and adds the
# endpoint customer-side runners connect to (runner.tf). stage2/ stays as
# the record of what Stage 2 ran. The lab, and its monthly rehearsal, live
# in the lab account (deploy/terraform/lab).
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 6.73" }
    random = { source = "hashicorp/random", version = "~> 3.7" }
  }
  # Partial configuration: the deploy workflow passes the bucket and key,
  #   terraform init -backend-config="bucket=<state bucket>" -backend-config="key=selfcheck/terraform.tfstate"
  # State is locked with S3's native lock file (Terraform 1.11+); there is no
  # DynamoDB table.
  backend "s3" {
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"
  default_tags { tags = { service = "selfcheck", env = var.env, stage = "3" } }
}
