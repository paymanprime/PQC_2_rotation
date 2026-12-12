# Database migrations run as a one-off task between two applies
# (scripts/rollout.sh): the first apply changes infrastructure and this task
# definition but keeps the services on their running images; this task then
# applies pending migrations as the owner and sets the application role's
# password; the second apply moves the services to the new images.

resource "aws_iam_role" "migrate_exec" {
  name = "selfcheck-migrate-exec-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "migrate_exec" {
  role       = aws_iam_role.migrate_exec.name
  policy_arn = "arn:${data.aws_partition.this.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# Only this execution role can read the owner's secret.
resource "aws_iam_role_policy" "migrate_secrets" {
  name = "owner-secrets"
  role = aws_iam_role.migrate_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = [aws_db_instance.this.master_user_secret[0].secret_arn, aws_secretsmanager_secret.db_app_password.arn, aws_secretsmanager_secret.data_keys.arn]
    }]
  })
}

resource "aws_security_group" "migrate" {
  name   = "selfcheck-migrate-${var.env}"
  vpc_id = aws_vpc.this.id
  egress {
    description     = "database"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.db.id]
  }
  egress {
    description = "image pull and logs, through the NAT gateway"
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

resource "aws_ecs_task_definition" "migrate" {
  family                   = "selfcheck-migrate-${var.env}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.migrate_exec.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([{
    name                   = "migrate"
    image                  = var.migrate_image
    essential              = true
    readonlyRootFilesystem = true
    user                   = "65532:65532"
    linuxParameters        = { capabilities = { drop = ["ALL"] } }
    environment = [
      { name = "PGHOST", value = aws_db_instance.this.address },
      { name = "PGDATABASE", value = "selfcheck" },
      { name = "PGSSLMODE", value = "verify-full" },
      { name = "PGSSLROOTCERT", value = "/etc/rds/global-bundle.pem" },
      { name = "PGCONNECT_TIMEOUT", value = "10" },
      { name = "AUTOPILOT_REGION", value = local.cell }, # recorded in the database once (Stage 5); the cell from Stage 6
    ]
    secrets = [
      { name = "PGUSER", valueFrom = "${aws_db_instance.this.master_user_secret[0].secret_arn}:username::" },
      { name = "PGPASSWORD", valueFrom = "${aws_db_instance.this.master_user_secret[0].secret_arn}:password::" },
      { name = "APP_PASSWORD", valueFrom = aws_secretsmanager_secret.db_app_password.arn },
      { name = "DATA_KEYS", valueFrom = aws_secretsmanager_secret.data_keys.arn }, # for "migrate sso set"
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.app.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "migrate"
      }
    }
  }])
}

output "migrate_task" { value = aws_ecs_task_definition.migrate.arn }
output "migrate_subnets" { value = join(",", aws_subnet.private[*].id) }
output "migrate_security_group" { value = aws_security_group.migrate.id }
