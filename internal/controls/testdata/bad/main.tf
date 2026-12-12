resource "aws_security_group" "ssh" {
  name = "open-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "db" {
  engine                  = "postgres"
  storage_encrypted       = false
  backup_retention_period = 1
  publicly_accessible     = true
}

resource "aws_iam_role_policy" "admin" {
  role = "x"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_kms_key" "data" {
  description = "no rotation"
}

resource "aws_cloudwatch_log_group" "forever" {
  name = "app"
}
