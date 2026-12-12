# PostgreSQL 16 for alert sign-ups, shared rate limits, opt-outs, the
# re-check queue and the outbox, and from Stage 2 the App's tenants,
# findings, changes, jobs and evidence. Multi-AZ from Stage 2 in production
# (var.db_multi_az), since customers' pull requests now depend on it. Connections must use TLS, and the
# services verify the server's name against the RDS certificate bundle in
# their images (sslmode=verify-full).

resource "aws_db_subnet_group" "this" {
  name       = "selfcheck-${var.env}"
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_db_parameter_group" "pg16" {
  name   = "selfcheck-pg16-${var.env}"
  family = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
  parameter {
    name  = "log_min_duration_statement"
    value = "500"
  }
  parameter {
    name  = "password_encryption"
    value = "scram-sha-256"
  }
}

resource "aws_security_group" "db" {
  name   = "selfcheck-db-${var.env}"
  vpc_id = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "db" {
  for_each = {
    selfcheck = aws_security_group.task.id
    alerts    = aws_security_group.alerts.id
    migrate   = aws_security_group.migrate.id
    web       = aws_security_group.web.id
    worker    = aws_security_group.worker.id
    runner    = aws_security_group.runner_control.id
  }
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "from the ${each.key} tasks"
}

resource "aws_db_instance" "this" {
  identifier                      = "selfcheck-${var.env}"
  engine                          = "postgres"
  engine_version                  = "16"
  instance_class                  = var.db_class
  allocated_storage               = 20
  max_allocated_storage           = 100
  storage_type                    = "gp3"
  storage_encrypted               = true
  db_name                         = "selfcheck"
  username                        = "owner"
  manage_master_user_password     = true # RDS keeps the owner's password in Secrets Manager and rotates it
  db_subnet_group_name            = aws_db_subnet_group.this.name
  parameter_group_name            = aws_db_parameter_group.pg16.name
  vpc_security_group_ids          = [aws_security_group.db.id]
  publicly_accessible             = false
  backup_retention_period         = 7
  copy_tags_to_snapshot           = true
  deletion_protection             = var.deletion_protection
  multi_az                        = var.db_multi_az
  auto_minor_version_upgrade      = true
  enabled_cloudwatch_logs_exports = ["postgresql"]
  skip_final_snapshot             = !var.deletion_protection
  final_snapshot_identifier       = "selfcheck-${var.env}-final"
}

# The application role's password: generated here, kept in Secrets
# Manager, and injected into tasks by their execution roles. The migration
# task sets it on the role with the owner's credentials.
resource "random_password" "db_app" {
  length  = 40
  special = false
}

resource "aws_secretsmanager_secret" "db_url" {
  name                    = "selfcheck/${var.env}/database-url"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "db_url" {
  secret_id     = aws_secretsmanager_secret.db_url.id
  secret_string = "postgres://app:${random_password.db_app.result}@${aws_db_instance.this.address}:5432/selfcheck?sslmode=verify-full&sslrootcert=/etc/rds/global-bundle.pem&connect_timeout=5"
}

resource "aws_secretsmanager_secret" "db_app_password" {
  name                    = "selfcheck/${var.env}/database-app-password"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "db_app_password" {
  secret_id     = aws_secretsmanager_secret.db_app_password.id
  secret_string = random_password.db_app.result
}

# The key that signs confirmation and unsubscribe links. Changing it
# invalidates every link already sent.
resource "random_password" "link_key" {
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "link_key" {
  name                    = "selfcheck/${var.env}/link-key"
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "link_key" {
  secret_id     = aws_secretsmanager_secret.link_key.id
  secret_string = random_password.link_key.result
}

# The self-check and alerts tasks share this execution role; it may read
# their two secrets and no others (not the owner's).
resource "aws_iam_role_policy" "execution_secrets" {
  name = "service-secrets"
  role = aws_iam_role.execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = [aws_secretsmanager_secret.db_url.arn, aws_secretsmanager_secret.link_key.arn]
    }]
  })
}

output "db_address" { value = aws_db_instance.this.address }
