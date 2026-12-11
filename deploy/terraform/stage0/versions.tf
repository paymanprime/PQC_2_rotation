terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
  # bucket and key are passed per environment: -backend-config=env/prod.hcl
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

variable "env" { type = string }           # "prod" or "staging"
variable "domain" { type = string }        # e.g. "check.example.com"
variable "zone_id" { type = string }       # Route 53 hosted zone for the domain
variable "image" { type = string }         # ECR image by digest: repo@sha256:...
variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}
variable "desired_tasks" {
  type    = number
  default = 2
}
