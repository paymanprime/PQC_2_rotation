# The image registry, in the production account. CI pushes each image once;
# staging and production both run it by digest. Apply once from a person's
# break-glass session, after bootstrap:
#
#   terraform init -backend-config="bucket=<production state bucket>" -backend-config="key=images/terraform.tfstate"
#   terraform apply -var staging_account_id=<id>

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
  backend "s3" {
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"
  default_tags { tags = { service = "selfcheck", stage = "0" } }
}

variable "staging_account_id" {
  description = "The staging account, which pulls images from this registry"
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.staging_account_id))
    error_message = "staging_account_id must be a 12-digit account ID."
  }
}

resource "aws_ecr_repository" "selfcheck" {
  name                 = "selfcheck"
  image_tag_mutability = "IMMUTABLE" # a tag, once pushed, always names the same image
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }
}

resource "aws_ecr_lifecycle_policy" "selfcheck" {
  repository = aws_ecr_repository.selfcheck.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the last 100 images; rollback needs only the recent ones"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 100 }
      action       = { type = "expire" }
    }]
  })
}

resource "aws_ecr_repository_policy" "selfcheck" {
  repository = aws_ecr_repository.selfcheck.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "StagingPulls"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.staging_account_id}:root" }
      Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    }]
  })
}

output "repository_url" { value = aws_ecr_repository.selfcheck.repository_url }
