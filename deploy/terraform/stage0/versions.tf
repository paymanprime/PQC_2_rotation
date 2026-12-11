terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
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
  default_tags { tags = { service = "selfcheck", env = var.env, stage = "0" } }
}
