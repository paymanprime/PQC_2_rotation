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
