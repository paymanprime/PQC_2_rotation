# Stage 4 (S2.9): credentials for the planner's two model providers. The
# keys are injected into the worker only, through the App's execution role.
# A provider is used once its key has a value in Secrets Manager and its
# model is named in var.model_provider_a or _b; until then the worker
# task definition does not reference the secret, so an empty secret never
# stops the worker from starting.

resource "aws_secretsmanager_secret" "model_provider_a" {
  name                    = "autopilot/${var.env}/model-provider-a"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret" "model_provider_b" {
  name                    = "autopilot/${var.env}/model-provider-b"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_iam_role_policy" "app_execution_model_secrets" {
  name = "model-secrets"
  role = aws_iam_role.app_execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = [aws_secretsmanager_secret.model_provider_a.arn, aws_secretsmanager_secret.model_provider_b.arn]
    }]
  })
}

locals {
  model_env = concat(
    var.model_provider_a == "" ? [] : [{ name = "MODEL_PROVIDER_A", value = var.model_provider_a }],
    var.model_provider_b == "" ? [] : [{ name = "MODEL_PROVIDER_B", value = var.model_provider_b }],
  )
  model_secrets = concat(
    var.model_provider_a == "" ? [] : [{ name = "MODEL_PROVIDER_A_KEY", valueFrom = aws_secretsmanager_secret.model_provider_a.arn }],
    var.model_provider_b == "" ? [] : [{ name = "MODEL_PROVIDER_B_KEY", valueFrom = aws_secretsmanager_secret.model_provider_b.arn }],
  )
}
