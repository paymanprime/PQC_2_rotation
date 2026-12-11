# Deadline-day sweep (Stage 1, M3): a one-off Fargate task that re-checks
# every design partner's names from the list in the sweep bucket, compares
# with the previous run and writes rows, a summary and a per-tenant CSV.
# EventBridge Scheduler starts it at the times in var.sweep_schedules
# (rehearsals on 1 and 8 March, the real run half an hour after
# enforcement begins on 15 March); a person can start one at any time with
# scripts/sweep.sh. The bucket is versioned, so no run overwrites another.

resource "aws_s3_bucket" "sweep" {
  bucket        = "selfcheck-sweep-${var.env}-${data.aws_caller_identity.me.account_id}"
  force_destroy = !var.deletion_protection
}

resource "aws_s3_bucket_versioning" "sweep" {
  bucket = aws_s3_bucket.sweep.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "sweep" {
  bucket = aws_s3_bucket.sweep.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_public_access_block" "sweep" {
  bucket                  = aws_s3_bucket.sweep.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "sweep" {
  bucket = aws_s3_bucket.sweep.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.sweep.arn, "${aws_s3_bucket.sweep.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.sweep]
}

resource "aws_s3_bucket_lifecycle_configuration" "sweep" {
  bucket = aws_s3_bucket.sweep.id
  rule {
    id     = "old-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration { noncurrent_days = 180 }
  }
}

# The task may read the target list and the previous run, and write runs.
resource "aws_iam_role" "sweep_task" {
  name = "selfcheck-sweep-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "sweep_task" {
  name = "sweep-bucket"
  role = aws_iam_role.sweep_task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = ["${aws_s3_bucket.sweep.arn}/targets.csv", "${aws_s3_bucket.sweep.arn}/runs/latest/*"]
      },
      { Effect = "Allow", Action = "s3:PutObject", Resource = "${aws_s3_bucket.sweep.arn}/runs/*" },
      # Without ListBucket, a missing object answers 403 rather than 404.
      { Effect = "Allow", Action = "s3:ListBucket", Resource = aws_s3_bucket.sweep.arn },
    ]
  })
}

resource "aws_security_group" "sweep" {
  name   = "selfcheck-sweep-${var.env}"
  vpc_id = aws_vpc.this.id
  egress {
    description      = "probes, S3, image pull and logs"
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
  egress {
    description = "VPC resolver"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["${cidrhost(var.vpc_cidr, 2)}/32"]
  }
  egress {
    description = "VPC resolver"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = ["${cidrhost(var.vpc_cidr, 2)}/32"]
  }
}

resource "aws_ecs_task_definition" "sweep" {
  family                   = "selfcheck-sweep-${var.env}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 2048
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.sweep_task.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([{
    name                   = "sweep"
    image                  = var.sweep_image
    essential              = true
    readonlyRootFilesystem = true
    user                   = "65532:65532"
    linuxParameters        = { capabilities = { drop = ["ALL"] } }
    environment = [for k, v in merge({
      SWEEP_BUCKET      = aws_s3_bucket.sweep.id
      AWS_REGION        = "us-east-1"
      PROBE_IPV6        = "1"
      PROBE_EGRESS_IPV6 = aws_vpc.this.ipv6_cidr_block
      RUN_KIND          = "manual"
    }, var.deadline == "" ? {} : { DEADLINE = var.deadline }) : { name = k, value = v }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.app.name
        awslogs-region        = "us-east-1"
        awslogs-stream-prefix = "sweep"
      }
    }
  }])
}

# EventBridge Scheduler may start this task definition, and pass it its roles.
resource "aws_iam_role" "scheduler" {
  name = "selfcheck-sweep-scheduler-${var.env}"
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

resource "aws_iam_role_policy" "scheduler" {
  name = "run-sweep"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "ecs:RunTask"
        Resource  = "${aws_ecs_task_definition.sweep.arn_without_revision}:*"
        Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.this.arn } }
      },
      { Effect = "Allow", Action = "iam:PassRole", Resource = [aws_iam_role.execution.arn, aws_iam_role.sweep_task.arn] },
    ]
  })
}

resource "aws_scheduler_schedule" "sweep" {
  for_each                     = var.sweep_schedules
  name                         = "selfcheck-sweep-${var.env}-${each.key}"
  schedule_expression          = "at(${each.value})"
  schedule_expression_timezone = "UTC"
  flexible_time_window { mode = "OFF" }
  target {
    arn      = aws_ecs_cluster.this.arn
    role_arn = aws_iam_role.scheduler.arn
    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.sweep.arn
      launch_type         = "FARGATE"
      network_configuration {
        subnets          = aws_subnet.private[*].id
        security_groups  = [aws_security_group.sweep.id]
        assign_public_ip = false
      }
    }
    input = jsonencode({ containerOverrides = [{ name = "sweep", environment = [{ name = "RUN_KIND", value = each.key }] }] })
    retry_policy {
      maximum_retry_attempts       = 2
      maximum_event_age_in_seconds = 3600
    }
  }
}

# --- Alarms --------------------------------------------------------------------
# The runbook's first question on deadline day is which names got worse;
# the alarm says when there are any, the summary says which.

resource "aws_cloudwatch_log_metric_filter" "sweep_worsened" {
  name           = "sweep-worsened"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "{ $.msg = \"sweep done\" }"
  metric_transformation {
    name      = "SweepWorsened"
    namespace = local.metric_namespace
    value     = "$.worsened"
  }
}

resource "aws_cloudwatch_log_metric_filter" "sweep_failed" {
  name           = "sweep-failed"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "{ $.msg = \"sweep failed\" }"
  metric_transformation {
    name      = "SweepFailed"
    namespace = local.metric_namespace
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "sweep" {
  for_each = {
    worsened = { metric = "SweepWorsened", description = "A sweep found names that got worse since the previous run. Read runs/latest/summary.json; follow docs/deadline-day.md." }
    failed   = { metric = "SweepFailed", description = "A sweep did not finish. Read its log stream (prefix sweep) and start it again with scripts/sweep.sh." }
  }
  alarm_name          = "selfcheck-${var.env}-sweep-${each.key}"
  alarm_description   = each.value.description
  namespace           = local.metric_namespace
  metric_name         = each.value.metric
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}

output "sweep_bucket" { value = aws_s3_bucket.sweep.id }
output "sweep_task" { value = aws_ecs_task_definition.sweep.arn }
output "sweep_security_group" { value = aws_security_group.sweep.id }
