locals {
  probe_name = "probe.${var.domain}"
  base_url   = "https://${var.domain}"
  # Configuration as environment, changed only through Terraform. Defaults
  # for everything not set here are in internal/selfcheck/config.go.
  app_environment = merge({
    TRUST_XFF         = "1"
    SITE_NAME         = var.site_name
    PROBE_EGRESS_IP   = join(" ", aws_eip.egress[*].public_ip)
    PROBE_EGRESS_NAME = local.probe_name
    PROBE_IPV6        = "1"
    PROBE_EGRESS_IPV6 = aws_vpc.this.ipv6_cidr_block
    ABUSE_EMAIL       = var.abuse_email
    OPT_OUT_DOMAINS   = join(" ", var.opt_out_domains)
    INTERNAL_ADDR     = ":9090"
    BASE_URL          = local.base_url
    CONFIRM_PER_HOUR  = tostring(var.confirm_per_hour)
  }, var.deadline == "" ? {} : { DEADLINE = var.deadline }, var.app_env)
}

resource "aws_ecs_cluster" "this" {
  name = "selfcheck-${var.env}"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/selfcheck/${var.env}"
  retention_in_days = 30
}

output "service_name" { value = aws_ecs_service.app.name }

# The execution role pulls the image, writes logs and injects the database
# URL and the link-signing key at start. There is deliberately no task
# role: the container holds no AWS credentials, so even a request that
# reached the task metadata endpoint would find none.
resource "aws_iam_role" "execution" {
  name = "selfcheck-exec-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:${data.aws_partition.this.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_ecs_task_definition" "app" {
  family                   = "selfcheck-${var.env}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([{
    name                   = "selfcheck"
    image                  = var.image
    essential              = true
    readonlyRootFilesystem = true
    user                   = "65532:65532"
    portMappings           = [{ containerPort = 8080, protocol = "tcp" }, { containerPort = 9090, protocol = "tcp", name = "internal" }]
    environment            = [for k, v in local.app_environment : { name = k, value = v }]
    linuxParameters        = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
    secrets = [
      { name = "DATABASE_URL", valueFrom = aws_secretsmanager_secret.db_url.arn },
      { name = "LINK_KEY", valueFrom = aws_secretsmanager_secret.link_key.arn },
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.app.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "app"
      }
    }
  }])
}

resource "aws_security_group" "task" {
  name   = "selfcheck-task-${var.env}"
  vpc_id = aws_vpc.this.id
  ingress {
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
  ingress {
    description     = "internal check API, for the alerts service only"
    from_port       = 9090
    to_port         = 9090
    protocol        = "tcp"
    security_groups = [aws_security_group.alerts.id]
  }
  egress {
    description      = "probes"
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
  egress {
    description     = "database"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.db.id]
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

resource "aws_ecs_service" "app" {
  name                               = "selfcheck"
  cluster                            = aws_ecs_cluster.this.id
  task_definition                    = aws_ecs_task_definition.app.arn
  desired_count                      = var.desired_tasks
  launch_type                        = "FARGATE"
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  health_check_grace_period_seconds  = 15
  propagate_tags                     = "SERVICE"
  enable_execute_command             = false
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.task.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.app.arn
    container_name   = "selfcheck"
    container_port   = 8080
  }
  # The alerts service finds the tasks' internal API by this name.
  service_registries {
    registry_arn = aws_service_discovery_service.selfcheck.arn
  }
  depends_on = [aws_ecs_account_setting_default.dual_stack]
}

# Tasks get IPv6 addresses only when this account setting is on; it applies
# to the whole account and can be set only through the API.
resource "aws_ecs_account_setting_default" "dual_stack" {
  name  = "dualStackIPv6"
  value = "enabled"
}

# Private DNS for the internal API: selfcheck.<namespace> resolves to the
# running tasks' addresses.
resource "aws_service_discovery_private_dns_namespace" "this" {
  name = "selfcheck-${var.env}.internal"
  vpc  = aws_vpc.this.id
}

resource "aws_service_discovery_service" "selfcheck" {
  name = "selfcheck"
  dns_config {
    namespace_id   = aws_service_discovery_private_dns_namespace.this.id
    routing_policy = "MULTIVALUE"
    dns_records {
      type = "A"
      ttl  = 10
    }
  }
  health_check_custom_config {}
}

resource "aws_appautoscaling_target" "app" {
  service_namespace  = "ecs"
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.app.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  min_capacity       = var.desired_tasks
  max_capacity       = var.max_tasks
}

resource "aws_appautoscaling_policy" "cpu" {
  name               = "cpu-50"
  service_namespace  = "ecs"
  resource_id        = aws_appautoscaling_target.app.resource_id
  scalable_dimension = aws_appautoscaling_target.app.scalable_dimension
  policy_type        = "TargetTrackingScaling"
  target_tracking_scaling_policy_configuration {
    target_value = 50
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}

output "cluster_name" { value = aws_ecs_cluster.this.name }

# What the services run, for the first apply of the next deploy
# (scripts/rollout.sh keeps them on these until migrations have run).
output "image" { value = var.image }
output "alerts_image" { value = var.alerts_image }
