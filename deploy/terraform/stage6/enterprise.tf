# Stage 6 enterprise features: customer-managed keys (S6.7) and audit-log
# exports (S6.6). Both act on resources in the customer's own account, which
# the customer's key policy and bucket policy open to the worker role
# (deploy/customer/); the grants here are the product's half and are
# useless without the customer's.
#
# Both carry StringNotEqualsIfExists on aws:ResourceAccount, which excludes
# this account: without it, a grant meant for customers' keys and buckets
# would also reach the product's own, which no feature needs.

# Customer-managed keys: GenerateDataKey and Decrypt on a KMS key outside
# this account, only with the tenant and purpose encryption context the
# keyring always sends (internal/cmk).
resource "aws_iam_role_policy" "worker_cmk" {
  name = "customer-managed-keys"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "CustomerKeysWithContext"
      Effect   = "Allow"
      Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
      Resource = "arn:${data.aws_partition.this.partition}:kms:*:*:key/*"
      Condition = {
        Null                    = { "kms:EncryptionContext:tenant" = "false", "kms:EncryptionContext:purpose" = "false" }
        StringNotEqualsIfExists = { "aws:ResourceAccount" = data.aws_caller_identity.me.account_id }
      }
    }]
  })
}

# Audit-log exports: objects under one prefix of a bucket outside this
# account; the worker also names the customer's account as the bucket's
# owner on every PUT (x-amz-expected-bucket-owner).
resource "aws_iam_role_policy" "worker_audit_export" {
  name = "audit-export"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PutAuditBatches"
      Effect   = "Allow"
      Action   = ["s3:PutObject"]
      Resource = "arn:${data.aws_partition.this.partition}:s3:::*/autopilot-audit/*"
      Condition = {
        StringNotEqualsIfExists = { "aws:ResourceAccount" = data.aws_caller_identity.me.account_id }
      }
    }]
  })
}

output "worker_role_arn" {
  description = "The worker role customers name in their key and bucket policies (deploy/customer/)"
  value       = aws_iam_role.worker.arn
}
