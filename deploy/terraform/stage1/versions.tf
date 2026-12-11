# Stage 1 starts as a copy of stage0 and replaces it: it uses the same state,
# so applying it changes the running Stage 0 service in place rather than
# building a second one. stage0/ stays as the record of what Stage 0 ran.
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
  default_tags { tags = { service = "selfcheck", env = var.env, stage = "1" } }
}
