# Stage 3: the endpoint customer-side runners connect to (runner control).
#
# A network load balancer passes TCP through, so the service terminates
# TLS itself: TLS 1.3 only, X25519MLKEM768 first, client certificates
# issued by the runner CA. The CA's key is an ML-DSA-65 key in KMS that
# never leaves it; the service signs runner certificates with it (RAW
# messages, ML_DSA_SHAKE_256) and has it sign a short-lived ML-DSA-65
# certificate for the service's own key, generated at start. The same app
# image runs it, in its runner-control mode.

variable "runner_domain" {
  description = "The name runners connect to, such as runner.example.com"
  type        = string
}

variable "runner_tasks" {
  description = "Runner-control tasks: 2, or 0 until the first deploy that has run the Stage 3 migration (scripts/rollout.sh)"
  type        = number
  default     = 2
}

resource "aws_kms_key" "runner_ca" {
  description              = "Runner CA (autopilot ${var.env}): signs runner certificates"
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Administer"
        Effect    = "Allow"
        Principal = { AWS = "arn:${data.aws_partition.this.partition}:iam::${data.aws_caller_identity.me.account_id}:root" }
        Action    = ["kms:Describe*", "kms:Get*", "kms:List*", "kms:TagResource", "kms:UntagResource", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"]
        Resource  = "*"
      },
      {
        Sid       = "RunnerControlSigns"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.runner_control.arn }
        Action    = ["kms:Sign", "kms:GetPublicKey"]
        Resource  = "*"
      },
    ]
  })
}

resource "aws_kms_alias" "runner_ca" {
  name          = "alias/autopilot-runner-ca-${var.env}"
  target_key_id = aws_kms_key.runner_ca.key_id
}

resource "aws_iam_role" "runner_control" {
  name = "autopilot-runner-control-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "runner_control" {
  name = "runner-ca"
  role = aws_iam_role.runner_control.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "SignWithTheRunnerCA", Effect = "Allow", Action = "kms:Sign", Resource = aws_kms_key.runner_ca.arn,
      Condition = { StringEquals = { "kms:SigningAlgorithm" = "ML_DSA_SHAKE_256", "kms:MessageType" = "RAW" } } },
      { Sid = "ReadItsPublicKey", Effect = "Allow", Action = "kms:GetPublicKey", Resource = aws_kms_key.runner_ca.arn },
    ]
  })
}

resource "aws_security_group" "runner_nlb" {
  name   = "autopilot-runner-nlb-${var.env}"
  vpc_id = aws_vpc.this.id
  ingress {
    description = "runners, from anywhere: they hold certificates from our CA"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    description = "the runner-control tasks"
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_lb" "runner" {
  name               = "autopilot-runner-${var.env}"
  load_balancer_type = "network"
  subnets            = aws_subnet.public[*].id
  security_groups    = [aws_security_group.runner_nlb.id]
}

resource "aws_lb_target_group" "runner" {
  name                 = "autopilot-runner-${var.env}"
  port                 = 8443
  protocol             = "TCP"
  target_type          = "ip"
  vpc_id               = aws_vpc.this.id
  deregistration_delay = 30 # long polls end within 25 s
  health_check { protocol = "TCP" }
}

resource "aws_lb_listener" "runner" {
  load_balancer_arn = aws_lb.runner.arn
  port              = 443
  protocol          = "TCP" # pass-through: TLS ends in the service, which checks client certificates
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.runner.arn
  }
}

resource "aws_route53_record" "runner" {
  zone_id = var.zone_id
  name    = var.runner_domain
  type    = "A"
  alias {
    name                   = aws_lb.runner.dns_name
    zone_id                = aws_lb.runner.zone_id
    evaluate_target_health = true
  }
}

resource "aws_security_group" "runner_control" {
  name   = "autopilot-runner-control-${var.env}"
  vpc_id = aws_vpc.this.id
  ingress {
    description     = "the network load balancer"
    from_port       = 8443
    to_port         = 8443
    protocol        = "tcp"
    security_groups = [aws_security_group.runner_nlb.id]
  }
  egress {
    description     = "database"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.db.id]
  }
  egress {
    description = "KMS, image pull and logs, through NAT"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ecs_task_definition" "runner_control" {
  family                   = "autopilot-runner-control-${var.env}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.app_execution.arn
  task_role_arn            = aws_iam_role.runner_control.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([merge(local.app_container, {
    name         = "runner-control"
    command      = ["runner-control"]
    portMappings = [{ containerPort = 8443, protocol = "tcp" }]
    environment = [
      { name = "AWS_REGION", value = var.region },
      { name = "RUNNER_CA_KMS_KEY", value = aws_kms_key.runner_ca.arn },
      { name = "RUNNER_DOMAIN", value = var.runner_domain },
      { name = "RUNNER_LISTEN", value = ":8443" },
    ]
    secrets          = [{ name = "DATABASE_URL", valueFrom = aws_secretsmanager_secret.db_url.arn }]
    logConfiguration = { logDriver = "awslogs", options = merge(local.app_logs, { awslogs-stream-prefix = "runner-control" }) }
  })])
}

resource "aws_ecs_service" "runner_control" {
  name            = "autopilot-runner-control"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.runner_control.arn
  desired_count   = var.runner_tasks
  launch_type     = "FARGATE"
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.runner_control.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.runner.arn
    container_name   = "runner-control"
    container_port   = 8443
  }
}

output "runner_url" { value = "https://${var.runner_domain}" }
output "runner_ca_key" { value = aws_kms_alias.runner_ca.name }
