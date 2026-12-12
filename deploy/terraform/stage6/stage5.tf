# Stage 5: what the app needs beyond Stage 4 (docs/stage5.md).

variable "elb_log_account" {
  description = "The region's Elastic Load Balancing account, for access-log delivery (AWS lists one per region; set in each env file)"
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.elb_log_account))
    error_message = "elb_log_account is a 12-digit account ID."
  }
}

variable "peer_hosts" {
  description = "The other cells' app hosts by cell, e.g. { eu = \"eu.app.example.com\" } in the US deployment; empty for one cell"
  type        = map(string)
  default     = {}
  validation {
    condition     = alltrue([for k, v in var.peer_hosts : can(regex("^(us|eu|ded-[a-z0-9][a-z0-9-]{1,23})$", k)) && can(regex("^[a-z0-9.-]+$", v))])
    error_message = "peer_hosts maps a cell (us, eu or ded-<name>) to a host name."
  }
}

locals {
  # PEER_HOSTS as the app reads it: every region, this one included.
  # Stage 6: keyed by cell, so a dedicated cell is routed to like a region.
  peer_hosts_env = join(",", [for k, v in merge(var.peer_hosts, { (local.cell) = var.app_domain }) : "${k}=https://${v}"])
  multi_region   = length(var.peer_hosts) > 0
  stage5_env = concat([{ name = "AUTOPILOT_REGION", value = local.cell }],
  local.multi_region ? [{ name = "PEER_HOSTS", value = local.peer_hosts_env }] : [])
  stage5_secrets = concat([{ name = "DATA_KEYS", valueFrom = aws_secretsmanager_secret.data_keys.arn }],
  local.multi_region ? [{ name = "DIRECTORY_KEY", valueFrom = aws_secretsmanager_secret.directory_key.arn }] : [])
}

# The data keys seal GitLab tokens and identity-provider secrets in the
# database (AES-256-GCM, bound to their owner). The web tier, which has no
# AWS role, seals them when a person pastes them; the worker opens them.
# Rotation: put a new key first ("k2:<base64>,k1:<base64>"), deploy, and
# remove the old key once nothing sealed under it remains. Terraform writes
# the first value only.
resource "random_bytes" "data_key" {
  length = 32
}

resource "aws_secretsmanager_secret" "data_keys" {
  name                    = "autopilot/${var.env}/data-keys"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "data_keys" {
  secret_id     = aws_secretsmanager_secret.data_keys.id
  secret_string = "k1:${random_bytes.data_key.base64}"
  lifecycle { ignore_changes = [secret_string] }
}

# The key the regions share for their internal directory endpoint. An
# operator puts the same value in every region before adding peer_hosts
# (deploy/runbooks/eu-region.md).
resource "aws_secretsmanager_secret" "directory_key" {
  name                    = "autopilot/${var.env}/directory-key"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}
