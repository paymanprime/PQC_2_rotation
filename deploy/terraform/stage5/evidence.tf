# Stage 4 (S4.4): the keys that sign the evidence chain's daily heads, the
# bucket that keeps exports, and the daily signing run. Heads are signed
# with ECDSA P-384 and with ML-DSA-65, both in KMS; only the worker may
# sign, and only with the expected algorithm on each key.

resource "aws_kms_key" "evidence_p384" {
  description              = "Evidence chain heads, ECDSA P-384 (autopilot ${var.env})"
  customer_master_key_spec = "ECC_NIST_P384"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 30
}

resource "aws_kms_key" "evidence_mldsa" {
  description              = "Evidence chain heads, ML-DSA-65 (autopilot ${var.env})"
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 30
}

resource "aws_iam_role_policy" "worker_evidence" {
  name = "evidence"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "SignHeadsP384"
        Effect    = "Allow"
        Action    = ["kms:Sign", "kms:GetPublicKey"]
        Resource  = aws_kms_key.evidence_p384.arn
        Condition = { StringEqualsIfExists = { "kms:SigningAlgorithm" = "ECDSA_SHA_384" } }
      },
      {
        Sid       = "SignHeadsMLDSA65"
        Effect    = "Allow"
        Action    = ["kms:Sign", "kms:GetPublicKey"]
        Resource  = aws_kms_key.evidence_mldsa.arn
        Condition = { StringEqualsIfExists = { "kms:SigningAlgorithm" = "ML_DSA_SHAKE_256" } }
      },
      {
        Sid      = "WriteExports"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetObject"]
        Resource = "${aws_s3_bucket.evidence.arn}/exports/*"
      },
    ]
  })
}

# Exports are written once and kept: Object Lock in governance mode for 400
# days. A tenant who leaves and asks for deletion can have it: an operator
# with s3:BypassGovernanceRetention removes the objects, and CloudTrail
# records that. (The audit bucket uses compliance mode, which nobody can
# shorten; see audit.tf.)
resource "aws_s3_bucket" "evidence" {
  bucket              = "autopilot-evidence-${var.env}-${data.aws_caller_identity.me.account_id}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = 400
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# The daily signing run at 00:10 UTC: the worker task, in one-shot mode,
# signs every tenant's head and exits.
resource "aws_iam_role" "evidence_scheduler" {
  name = "autopilot-evidence-scheduler-${var.env}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.me.account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "evidence_scheduler" {
  name = "run-evidence-sign"
  role = aws_iam_role.evidence_scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "ecs:RunTask"
        Resource  = "${aws_ecs_task_definition.worker.arn_without_revision}:*"
        Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.this.arn } }
      },
      { Effect = "Allow", Action = "iam:PassRole", Resource = [aws_iam_role.app_execution.arn, aws_iam_role.worker.arn] },
    ]
  })
}

resource "aws_scheduler_schedule" "evidence_sign" {
  name                         = "autopilot-evidence-sign-${var.env}"
  schedule_expression          = "cron(10 0 * * ? *)"
  schedule_expression_timezone = "UTC"
  flexible_time_window { mode = "OFF" }
  target {
    arn      = aws_ecs_cluster.this.arn
    role_arn = aws_iam_role.evidence_scheduler.arn
    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.worker.arn
      launch_type         = "FARGATE"
      network_configuration {
        subnets          = aws_subnet.private[*].id
        security_groups  = [aws_security_group.worker.id]
        assign_public_ip = false
      }
    }
    input = jsonencode({ containerOverrides = [{ name = "worker", command = ["worker", "-once", "evidence-sign"] }] })
  }
}

output "evidence_keys" {
  description = "Publish the SHA-256 of each key's public key (aws kms get-public-key, then sha256sum) on the trust page; the board shows the same."
  value       = { p384 = aws_kms_key.evidence_p384.arn, ml_dsa_65 = aws_kms_key.evidence_mldsa.arn }
}
