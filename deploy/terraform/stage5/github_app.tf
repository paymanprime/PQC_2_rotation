# The GitHub App's private key lives in KMS. The key is created here
# without material; two operators import the PEM GitHub generated, by the
# runbook in deploy/runbooks/app-key.md (get-parameters-for-import with
# RSA_AES_KEY_WRAP_SHA_256, wrap locally, import-key-material), then shred
# the PEM. The material is never in Terraform state.
resource "aws_kms_external_key" "github_app" {
  description             = "GitHub App private key (autopilot ${var.env})"
  key_spec                = "RSA_2048"
  key_usage               = "SIGN_VERIFY"
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Admin"
        Effect    = "Allow"
        Principal = { AWS = "arn:${data.aws_partition.this.partition}:iam::${data.aws_caller_identity.me.account_id}:root" }
        Action = [
          "kms:Describe*", "kms:Get*", "kms:List*", "kms:ImportKeyMaterial", "kms:DeleteImportedKeyMaterial",
          "kms:TagResource", "kms:UntagResource", "kms:PutKeyPolicy", "kms:UpdateKeyDescription",
          "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:EnableKey", "kms:DisableKey",
          "kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias",
        ]
        Resource = "*"
      },
      { Sid = "WorkerSigns", Effect = "Allow", Principal = { AWS = aws_iam_role.worker.arn }, Action = "kms:Sign", Resource = "*" },
      # Nobody may use the key for anything else.
      { Sid = "NoOtherUse", Effect = "Deny", Principal = { AWS = "*" }, Action = ["kms:Decrypt", "kms:Encrypt", "kms:ReEncrypt*", "kms:Verify"], Resource = "*" },
    ]
  })
}

resource "aws_kms_alias" "github_app" {
  name          = "alias/autopilot-github-app-${var.env}"
  target_key_id = aws_kms_external_key.github_app.key_id
}

# Each installation token costs one Sign; tokens are cached for about 50
# minutes, so Sign calls per hour should stay near the number of
# installations. KMS reports its API calls in the AWS/Usage namespace, per
# account: the worker signs for the App, and from Stage 3 runner control
# signs runner certificates (an enrolment or a renewal each, a few a day).
resource "aws_cloudwatch_metric_alarm" "app_key_signs" {
  alarm_name          = "autopilot-app-key-signs-${var.env}"
  namespace           = "AWS/Usage"
  metric_name         = "CallCount"
  dimensions          = { Service = "KMS", Type = "API", Resource = "Sign", Class = "None" }
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 2
  threshold           = var.app_key_signs_per_hour
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  alarm_description   = "KMS Sign calls above the expected rate for two hours: installation tokens are not being cached, or the key is being used by something else (runbook: app-key.md)."
}
