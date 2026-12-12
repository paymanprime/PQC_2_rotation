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
  description = "Self-check image by digest: <registry>/selfcheck@sha256:..."
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must be pinned by digest."
  }
}

variable "alerts_image" {
  description = "Alerts service image by digest (Dockerfile target alerts)"
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.alerts_image))
    error_message = "alerts_image must be pinned by digest."
  }
}

variable "migrate_image" {
  description = "Migration task image by digest (Dockerfile target migrate)"
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.migrate_image))
    error_message = "migrate_image must be pinned by digest."
  }
}

variable "sweep_image" {
  description = "Sweep task image by digest (Dockerfile target sweep)"
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.sweep_image))
    error_message = "sweep_image must be pinned by digest."
  }
}

variable "alerts_tasks" {
  description = "Alerts service tasks: 1, or 0 while the first Stage 1 deploy has not yet run its migrations (scripts/rollout.sh)"
  type        = number
  default     = 1
  validation {
    condition     = contains([0, 1], var.alerts_tasks)
    error_message = "alerts_tasks must be 0 or 1."
  }
}

variable "db_class" {
  description = "RDS instance class: db.t4g.small in production, db.t4g.micro in staging"
  type        = string
  default     = "db.t4g.small"
}

variable "mail_from" {
  description = "Local part of the address alerts come from: <mail_from>@<domain>"
  type        = string
  default     = "alerts"
}

variable "confirm_per_hour" {
  description = "Confirmation e-mails the whole service may send per hour"
  type        = number
  default     = 200
}

variable "sweep_schedules" {
  description = "One-time runs of the deadline-day sweep: run kind => UTC time (YYYY-MM-DDThh:mm:ss)"
  type        = map(string)
  default     = {}
  validation {
    condition = alltrue([
      for k, t in var.sweep_schedules : can(regex("^[a-z0-9-]{1,32}$", k)) && can(regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}$", t))
    ])
    error_message = "sweep_schedules: keys are run kinds (lower-case, digits, hyphens); values look like 2027-03-15T00:30:00."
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
  description = "Extra environment for the container, such as the validation profile's limits (see internal/selfcheck/config.go)"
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

# --- Stage 2: the GitHub App ---------------------------------------------------------

variable "app_domain" {
  description = "The App's host name, such as app.example.com; served by the same load balancer"
  type        = string
}

variable "app_image" {
  description = "App image by digest (Dockerfile target app): web and worker"
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.app_image))
    error_message = "app_image must be pinned by digest."
  }
}

variable "scan_image" {
  description = "Scan sandbox image by digest (Dockerfile target scan)"
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.scan_image))
    error_message = "scan_image must be pinned by digest."
  }
}

variable "github_app_id" {
  description = "The GitHub App's numeric ID"
  type        = string
}

variable "github_client_id" {
  description = "The GitHub App's OAuth client ID (Iv1... or Iv23...)"
  type        = string
}

variable "github_api_version" {
  description = "X-GitHub-Api-Version the App sends; empty for the default built into it"
  type        = string
  default     = ""
}

variable "app_tasks" {
  description = "Web and worker tasks each: 0 until the first Stage 2 migration has run (scripts/rollout.sh)"
  type        = number
  default     = 2
}

variable "probe_after_merge" {
  description = "Re-check the host a merged change names, from the published probe addresses"
  type        = bool
  default     = true
}

variable "db_multi_az" {
  description = "Multi-AZ database (production)"
  type        = bool
  default     = false
}

variable "sandbox_cidr" {
  description = "The scan sandbox's own VPC: no internet gateway, no NAT, no peering"
  type        = string
  default     = "10.30.0.0/16"
}

variable "app_key_signs_per_hour" {
  description = "Alarm when KMS Sign calls exceed this per hour: tokens are cached for about 50 minutes, so this is roughly the number of installations"
  type        = number
  default     = 500
}

# Stage 4: the planner's model providers, as "anthropic:MODEL" or
# "openai:MODEL[@https://host]". Put the provider's key in the
# corresponding Secrets Manager secret (gateway.tf) before naming a model.
# Empty: no provider, and the planner says so on the board.
variable "model_provider_a" {
  type    = string
  default = ""
  validation {
    condition     = var.model_provider_a == "" || can(regex("^(anthropic|openai):[^@ ]+(@https://[a-z0-9.-]+)?$", var.model_provider_a))
    error_message = "model_provider_a: anthropic:MODEL or openai:MODEL[@https://host]."
  }
}

variable "model_provider_b" {
  type    = string
  default = ""
  validation {
    condition     = var.model_provider_b == "" || can(regex("^(anthropic|openai):[^@ ]+(@https://[a-z0-9.-]+)?$", var.model_provider_b))
    error_message = "model_provider_b: anthropic:MODEL or openai:MODEL[@https://host]."
  }
}
