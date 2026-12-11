variable "env" {
  description = "prod or staging"
  type        = string
  validation {
    condition     = contains(["prod", "staging"], var.env)
    error_message = "env must be prod or staging."
  }
}

variable "domain" {
  description = "The service's name, such as check.example.com (staging: staging.check.example.com)"
  type        = string
}

variable "zone_id" {
  description = "Route 53 hosted zone that holds var.domain"
  type        = string
}

variable "image" {
  description = "Container image by digest: <registry>/selfcheck@sha256:..."
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must be pinned by digest."
  }
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "desired_tasks" {
  description = "Minimum task count; autoscaling adds up to max_tasks"
  type        = number
  default     = 2
}

variable "max_tasks" {
  type    = number
  default = 6
}

variable "alert_email" {
  description = "Address subscribed to the alarm topic (confirm the subscription e-mail once); empty for none"
  type        = string
  default     = ""
}

variable "abuse_email" {
  description = "Published on the about-probes and privacy pages"
  type        = string
  default     = ""
}

variable "site_name" {
  type    = string
  default = "Chrome P-256 deadline check"
}

variable "opt_out_domains" {
  description = "Domains (with their subdomains) whose owners asked not to be checked"
  type        = list(string)
  default     = []
}

variable "app_env" {
  description = "Extra environment for the container, such as the validation profile's limits (see cmd/selfcheck/config.go)"
  type        = map(string)
  default     = {}
}

variable "waf_checks_per_5min" {
  description = "WAF rate rule: requests to /check and /api/ per client address per 5 minutes"
  type        = number
  default     = 100
}

variable "deletion_protection" {
  type    = bool
  default = true
}

variable "uptime_check" {
  description = "Route 53 health check that checks the service's own name through its own API"
  type        = bool
  default     = true
}

variable "fixtures" {
  description = "Create the staging fixture endpoints of the Stage 0 plan, Table 20 (staging only)"
  type        = bool
  default     = false
}

variable "fixtures_acme_email" {
  description = "Contact address for the Let's Encrypt account of the incomplete-chain fixture"
  type        = string
  default     = ""
}

variable "deadline" {
  description = "Chrome's enforcement date (RFC 3339, UTC); empty keeps the service's default, 2027-03-15T00:00:00Z"
  type        = string
  default     = ""
  validation {
    condition     = var.deadline == "" || can(regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$", var.deadline))
    error_message = "deadline must look like 2027-03-15T00:00:00Z."
  }
}
