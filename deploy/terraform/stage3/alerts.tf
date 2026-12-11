# The alerts service: one task that re-checks watched names hourly through
# the self-check's internal API, sends the alerts that are due and the
# confirmations the self-check queued, and purges old personal data. Its
# task role may send e-mail through SES, from one address only, and do
# nothing else; the self-check tasks still have no task role at all.

resource "aws_iam_role" "alerts_task" {
  name = "selfcheck-alerts-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "alerts_send" {
  name = "send-alerts"
  role = aws_iam_role.alerts_task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "ses:SendEmail"
      Resource = [
        aws_sesv2_email_identity.domain.arn,
        aws_sesv2_configuration_set.alerts.arn,
      ]
      Condition = { StringEquals = { "ses:FromAddress" = local.mail_from_address } }
    }]
  })
}

resource "aws_security_group" "alerts" {
  name   = "selfcheck-alerts-${var.env}"
  vpc_id = aws_vpc.this.id
  egress {
    description = "the self-check's internal API"
    from_port   = 9090
    to_port     = 9090
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr] # tasks' addresses change; the tasks' own group admits only this group
  }
  egress {
    description     = "database"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.db.id]
  }
  egress {
    description = "SES API, image pull and logs, through the NAT gateway"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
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

resource "aws_ecs_task_definition" "alerts" {
  family                   = "selfcheck-alerts-${var.env}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.alerts_task.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([{
    name                   = "alerts"
    image                  = var.alerts_image
    essential              = true
    readonlyRootFilesystem = true
    user                   = "65532:65532"
    linuxParameters        = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
    environment = [for k, v in merge({
      PROBER_URL     = "http://selfcheck.${aws_service_discovery_private_dns_namespace.this.name}:9090"
      BASE_URL       = local.base_url
      MAIL_FROM      = local.mail_from_address
      SES_CONFIG_SET = aws_sesv2_configuration_set.alerts.configuration_set_name
      AWS_REGION     = "us-east-1"
    }, var.deadline == "" ? {} : { DEADLINE = var.deadline }) : { name = k, value = v }]
    secrets = [
      { name = "DATABASE_URL", valueFrom = aws_secretsmanager_secret.db_url.arn },
      { name = "LINK_KEY", valueFrom = aws_secretsmanager_secret.link_key.arn },
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.app.name
        awslogs-region        = "us-east-1"
        awslogs-stream-prefix = "alerts"
      }
    }
  }])
}

# One task. During a deploy two overlap for a minute; the re-check queue,
# the alert ledger and the outbox keep them from doing anything twice.
resource "aws_ecs_service" "alerts" {
  name                               = "alerts"
  cluster                            = aws_ecs_cluster.this.id
  task_definition                    = aws_ecs_task_definition.alerts.arn
  desired_count                      = var.alerts_tasks
  launch_type                        = "FARGATE"
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  propagate_tags                     = "SERVICE"
  enable_execute_command             = false
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.alerts.id]
    assign_public_ip = false
  }
}

# --- Alarms --------------------------------------------------------------------

resource "aws_cloudwatch_log_metric_filter" "alerts_cycles" {
  name           = "alerts-cycles"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "{ $.msg = \"alerts cycle\" }"
  metric_transformation {
    name      = "AlertsCycles"
    namespace = local.metric_namespace
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "outbox_dropped" {
  name           = "outbox-dropped"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "{ $.msg = \"outbox\" }"
  metric_transformation {
    name      = "OutboxDropped"
    namespace = local.metric_namespace
    value     = "$.dropped"
  }
}

locals {
  alerts_alarms = {
    # The service logs a cycle every 5 minutes; none for two hours means it
    # is stuck or not running, and no alerts are going out.
    "alerts-stalled" = {
      namespace   = local.metric_namespace
      metric      = "AlertsCycles"
      stat        = "Sum"
      dims        = {}
      period      = 3600
      evaluations = 2
      comparison  = "LessThanThreshold"
      threshold   = 1
      missing     = "breaching"
      description = "No alerts cycle for two hours. Check the alerts service's log and the database."
    }
    "outbox-dropped" = {
      namespace   = local.metric_namespace
      metric      = "OutboxDropped"
      stat        = "Sum"
      dims        = {}
      period      = 3600
      evaluations = 1
      comparison  = "GreaterThanThreshold"
      threshold   = 0
      missing     = "notBreaching"
      description = "Messages were dropped after repeated or permanent SES refusals. Read the outbox log lines (message ids only)."
    }
    # SES reviews accounts above 5% bounces or 0.1% complaints.
    "ses-bounce-rate" = {
      namespace   = "AWS/SES"
      metric      = "Reputation.BounceRate"
      stat        = "Maximum"
      dims        = {}
      period      = 3600
      evaluations = 1
      comparison  = "GreaterThanThreshold"
      threshold   = 0.03
      missing     = "notBreaching"
      description = "Bounce rate above 3%. Look for sign-up abuse before SES pauses sending."
    }
    "ses-complaint-rate" = {
      namespace   = "AWS/SES"
      metric      = "Reputation.ComplaintRate"
      stat        = "Maximum"
      dims        = {}
      period      = 3600
      evaluations = 1
      comparison  = "GreaterThanThreshold"
      threshold   = 0.0005
      missing     = "notBreaching"
      description = "Complaint rate above 0.05%. Look for sign-up abuse before SES pauses sending."
    }
    "db-free-storage" = {
      namespace   = "AWS/RDS"
      metric      = "FreeStorageSpace"
      stat        = "Minimum"
      dims        = { DBInstanceIdentifier = aws_db_instance.this.identifier }
      period      = 300
      evaluations = 3
      comparison  = "LessThanThreshold"
      threshold   = 2e9
      missing     = "notBreaching"
      description = "Less than 2 GB free on the database. Storage grows automatically to 100 GB; find out why."
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "alerts" {
  for_each            = { for k, v in local.alerts_alarms : k => v if var.alerts_tasks > 0 || v.namespace != local.metric_namespace }
  alarm_name          = "selfcheck-${var.env}-${each.key}"
  alarm_description   = each.value.description
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  statistic           = each.value.stat
  dimensions          = each.value.dims
  period              = each.value.period
  evaluation_periods  = each.value.evaluations
  threshold           = each.value.threshold
  comparison_operator = each.value.comparison
  treat_missing_data  = each.value.missing
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}
