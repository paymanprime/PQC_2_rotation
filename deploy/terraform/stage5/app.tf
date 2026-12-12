# Stage 2: the GitHub App. Two services from one image:
#   web    - webhooks and the board, behind the existing load balancer on
#            its own host name; database credentials only, no task role.
#   worker - jobs; its task role is the only principal that may sign with
#            the App key, assume customer roles and start scan tasks. Its
#            post-merge probes leave through the NAT gateways, so they come
#            from the probe addresses published since Stage 0.
# Both connect to the database as the application role, the one the
# self-check uses; row-level security keeps tenants apart.

resource "aws_acm_certificate" "app" {
  domain_name       = var.app_domain
  validation_method = "DNS"
  key_algorithm     = "EC_secp384r1" # chains to Amazon Root CA 4, as the site does
  lifecycle { create_before_destroy = true }
}

resource "aws_route53_record" "app_validation" {
  for_each = { for o in aws_acm_certificate.app.domain_validation_options : o.domain_name => o }
  zone_id  = var.zone_id
  name     = each.value.resource_record_name
  type     = each.value.resource_record_type
  records  = [each.value.resource_record_value]
  ttl      = 300
}

resource "aws_acm_certificate_validation" "app" {
  certificate_arn         = aws_acm_certificate.app.arn
  validation_record_fqdns = [for r in aws_route53_record.app_validation : r.fqdn]
}

resource "aws_lb_listener_certificate" "app" {
  listener_arn    = aws_lb_listener.https.arn
  certificate_arn = aws_acm_certificate_validation.app.certificate_arn
}

resource "aws_route53_record" "app" {
  for_each = toset(["A", "AAAA"])
  zone_id  = var.zone_id
  name     = var.app_domain
  type     = each.key
  alias {
    name                   = aws_lb.site.dns_name
    zone_id                = aws_lb.site.zone_id
    evaluate_target_health = true
  }
}

resource "aws_lb_target_group" "web" {
  name                 = "autopilot-web-${var.env}"
  port                 = 8080
  protocol             = "HTTP"
  target_type          = "ip"
  vpc_id               = aws_vpc.this.id
  deregistration_delay = 15
  health_check {
    path                = "/healthz"
    interval            = 10
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

resource "aws_lb_listener_rule" "web" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 10
  condition {
    host_header { values = [var.app_domain] }
  }
  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}

# Secrets: generated here where possible. The GitHub ones are put in once
# by an operator (deploy/runbooks/app-setup.md) and never appear in
# Terraform state.
resource "random_password" "session_key" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret" "session_key" {
  name                    = "autopilot/${var.env}/session-key"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "session_key" {
  secret_id     = aws_secretsmanager_secret.session_key.id
  secret_string = random_password.session_key.result
}

resource "aws_secretsmanager_secret" "webhook_secrets" {
  name                    = "autopilot/${var.env}/webhook-secrets" # "new" or "new,old" during rotation
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret" "client_secret" {
  name                    = "autopilot/${var.env}/github-client-secret"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

# The App's own execution role: it may read the App's secrets and the
# database URL, and nothing of the self-check's.
resource "aws_iam_role" "app_execution" {
  name = "autopilot-app-exec-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "app_execution" {
  role       = aws_iam_role.app_execution.name
  policy_arn = "arn:${data.aws_partition.this.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy" "app_execution_secrets" {
  name = "app-secrets"
  role = aws_iam_role.app_execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Action = "secretsmanager:GetSecretValue"
      Resource = [aws_secretsmanager_secret.db_url.arn, aws_secretsmanager_secret.session_key.arn,
        aws_secretsmanager_secret.webhook_secrets.arn, aws_secretsmanager_secret.client_secret.arn,
      aws_secretsmanager_secret.data_keys.arn, aws_secretsmanager_secret.directory_key.arn]
    }]
  })
}

resource "aws_cloudwatch_log_group" "autopilot" {
  name              = "/autopilot/${var.env}"
  retention_in_days = 30
}

locals {
  app_container = {
    image                  = var.app_image
    essential              = true
    readonlyRootFilesystem = true
    user                   = "65532:65532"
    linuxParameters        = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
  }
  app_logs           = { awslogs-group = aws_cloudwatch_log_group.autopilot.name, awslogs-region = var.region }
  github_api_version = var.github_api_version == "" ? [] : [{ name = "GITHUB_API_VERSION", value = var.github_api_version }]
}

resource "aws_ecs_task_definition" "web" {
  family                   = "autopilot-web-${var.env}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.app_execution.arn # and no task_role_arn: the web tier holds no AWS credentials
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([merge(local.app_container, {
    name         = "web"
    command      = ["web"]
    portMappings = [{ containerPort = 8080, protocol = "tcp" }]
    environment = concat([
      { name = "BASE_URL", value = "https://${var.app_domain}" },
      { name = "GITHUB_CLIENT_ID", value = var.github_client_id },
      { name = "SCANNER_ROLE_ARN", value = aws_iam_role.worker.arn },
      { name = "RUNNER_URL", value = "https://${var.runner_domain}" },
    ], local.github_api_version, local.stage5_env)
    secrets = concat([
      { name = "DATABASE_URL", valueFrom = aws_secretsmanager_secret.db_url.arn },
      { name = "SESSION_KEY", valueFrom = aws_secretsmanager_secret.session_key.arn },
      { name = "WEBHOOK_SECRETS", valueFrom = aws_secretsmanager_secret.webhook_secrets.arn },
      { name = "GITHUB_CLIENT_SECRET", valueFrom = aws_secretsmanager_secret.client_secret.arn },
    ], local.stage5_secrets)
    logConfiguration = { logDriver = "awslogs", options = merge(local.app_logs, { awslogs-stream-prefix = "web" }) }
  })])
}

resource "aws_security_group" "web" {
  name   = "autopilot-web-${var.env}"
  vpc_id = aws_vpc.this.id
  ingress {
    description     = "the load balancer"
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
  egress {
    description = "GitHub sign-in, customers' identity providers, the other region, image pull and logs, through NAT"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    description     = "database"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.db.id]
  }
}

resource "aws_ecs_service" "web" {
  name                               = "autopilot-web"
  cluster                            = aws_ecs_cluster.this.id
  task_definition                    = aws_ecs_task_definition.web.arn
  desired_count                      = var.app_tasks
  launch_type                        = "FARGATE"
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  health_check_grace_period_seconds  = 15
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.web.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.web.arn
    container_name   = "web"
    container_port   = 8080
  }
}

# The worker's role. Customers name this role in their trust policies, so
# its name is fixed per environment.
resource "aws_iam_role" "worker" {
  name = "autopilot-cloud-scanner-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "worker" {
  name = "worker"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "SignAppJWT", Effect = "Allow", Action = "kms:Sign", Resource = aws_kms_external_key.github_app.arn,
      Condition = { StringEquals = { "kms:SigningAlgorithm" = "RSASSA_PKCS1_V1_5_SHA_256", "kms:MessageType" = "DIGEST" } } },
      # Customer roles: their trust policies require the tenant's external
      # identifier, which only the database knows. Roles in this account
      # are not customers', and are refused.
      { Sid = "AssumeCustomerRoles", Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:${data.aws_partition.this.partition}:iam::*:role/*" },
      { Sid = "NotOurOwnRoles", Effect = "Deny", Action = "sts:AssumeRole", Resource = "arn:${data.aws_partition.this.partition}:iam::${data.aws_caller_identity.me.account_id}:role/*" },
      { Sid = "RunScans", Effect = "Allow", Action = "ecs:RunTask", Resource = "${aws_ecs_task_definition.scan.arn_without_revision}:*",
      Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.scan.arn } } },
      { Sid = "WatchScans", Effect = "Allow", Action = ["ecs:DescribeTasks", "ecs:StopTask"],
      Resource = "arn:${data.aws_partition.this.partition}:ecs:${var.region}:${data.aws_caller_identity.me.account_id}:task/${aws_ecs_cluster.scan.name}/*" },
      { Sid = "PassOnlyTheSandboxExecutionRole", Effect = "Allow", Action = "iam:PassRole", Resource = aws_iam_role.scan_execution.arn,
      Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } } },
      { Sid = "ScanBucket", Effect = "Allow", Action = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"], Resource = "${aws_s3_bucket.scan.arn}/*" },
    ]
  })
}

resource "aws_ecs_task_definition" "worker" {
  family                   = "autopilot-worker-${var.env}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 2048
  execution_role_arn       = aws_iam_role.app_execution.arn
  task_role_arn            = aws_iam_role.worker.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([merge(local.app_container, {
    name    = "worker"
    command = ["worker"]
    environment = concat([
      { name = "AWS_REGION", value = var.region },
      { name = "GITHUB_APP_ID", value = var.github_app_id },
      { name = "GITHUB_APP_KMS_KEY", value = aws_kms_external_key.github_app.arn },
      { name = "SCAN_CLUSTER", value = aws_ecs_cluster.scan.name },
      { name = "SCAN_TASK_DEFINITION", value = aws_ecs_task_definition.scan.arn },
      { name = "SCAN_SUBNETS", value = join(",", aws_subnet.sandbox[*].id) },
      { name = "SCAN_SECURITY_GROUPS", value = aws_security_group.sandbox.id },
      { name = "SCAN_BUCKET", value = aws_s3_bucket.scan.id },
      { name = "PROBE_AFTER_MERGE", value = var.probe_after_merge ? "1" : "0" },
      # Stage 4 (evidence.tf): exports and the head-signing keys.
      { name = "EVIDENCE_BUCKET", value = aws_s3_bucket.evidence.id },
      { name = "EVIDENCE_P384_KEY", value = aws_kms_key.evidence_p384.arn },
      { name = "EVIDENCE_MLDSA_KEY", value = aws_kms_key.evidence_mldsa.arn },
      # Stage 5 (stage5.tf): GitLab webhooks point at this region's host.
      { name = "BASE_URL", value = "https://${var.app_domain}" },
    ], local.github_api_version, local.model_env, local.stage5_env)
    secrets          = concat([{ name = "DATABASE_URL", valueFrom = aws_secretsmanager_secret.db_url.arn }], local.model_secrets, local.stage5_secrets)
    logConfiguration = { logDriver = "awslogs", options = merge(local.app_logs, { awslogs-stream-prefix = "worker" }) }
  })])
}

resource "aws_security_group" "worker" {
  name   = "autopilot-worker-${var.env}"
  vpc_id = aws_vpc.this.id
  egress {
    description = "GitHub, AWS APIs and post-merge probes, through NAT"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    description     = "database"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.db.id]
  }
}

resource "aws_ecs_service" "worker" {
  name            = "autopilot-worker"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.worker.arn
  desired_count   = var.app_tasks
  launch_type     = "FARGATE"
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.worker.id]
    assign_public_ip = false
  }
}

# Jobs that fail and are retried are normal (a role not created yet, a
# rate limit); many in a short time are not.
resource "aws_cloudwatch_log_metric_filter" "job_failures" {
  name           = "autopilot-job-failures-${var.env}"
  log_group_name = aws_cloudwatch_log_group.autopilot.name
  pattern        = "{ $.msg = \"job failed\" }"
  metric_transformation {
    name      = "JobFailures"
    namespace = "Autopilot/${var.env}"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "job_failures" {
  alarm_name          = "autopilot-job-failures-${var.env}"
  namespace           = "Autopilot/${var.env}"
  metric_name         = "JobFailures"
  statistic           = "Sum"
  period              = 900
  evaluation_periods  = 1
  threshold           = 20
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  alarm_description   = "More than 20 App jobs failed in 15 minutes: see the worker's log (runbook: app-operations.md)."
}

output "app_url" { value = "https://${var.app_domain}" }
output "app_services" { value = [aws_ecs_service.web.name, aws_ecs_service.worker.name] }
output "scanner_role_arn" { value = aws_iam_role.worker.arn }
output "github_app_key" { value = aws_kms_alias.github_app.name }
output "webhook_url" { value = "https://${var.app_domain}/github/webhook" }
output "oauth_callback_url" { value = "https://${var.app_domain}/callback" }
# The secrets an operator fills in once (deploy/runbooks/app-setup.md);
# the rollout starts the App only when each has a value.
output "app_operator_secrets" {
  value = join(" ", concat([aws_secretsmanager_secret.webhook_secrets.name, aws_secretsmanager_secret.client_secret.name],
  local.multi_region ? [aws_secretsmanager_secret.directory_key.name] : []))
}
