# The scan sandbox: one Fargate task per scan, each in its own hardware-
# virtualized environment. No task role. Its own VPC, with no internet
# gateway, no NAT and no peering: the route table holds only the local
# route and the S3 gateway endpoint. ECR and CloudWatch Logs are reached
# through interface endpoints, used by the Fargate agent with the execution
# role to pull the image and ship logs; the container has no credentials
# to use them. A DNS firewall answers only amazonaws.com names, which
# closes DNS as a channel out. (It is a separate VPC because the Stage 1
# prober in the main VPC must resolve any name.)

resource "aws_vpc" "sandbox" {
  cidr_block           = var.sandbox_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true # required for the endpoints' private DNS names
  tags                 = { Name = "autopilot-sandbox-${var.env}" }
}

# Flow logs: a scan task that tries to connect anywhere but S3 and the
# endpoints shows up here as a rejected flow.
resource "aws_flow_log" "sandbox" {
  vpc_id               = aws_vpc.sandbox.id
  traffic_type         = "REJECT"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.sandbox_flows.arn
  iam_role_arn         = aws_iam_role.flow_logs.arn
}

resource "aws_cloudwatch_log_group" "sandbox_flows" {
  name              = "/autopilot/${var.env}/sandbox-rejected-flows"
  retention_in_days = 30
}

resource "aws_iam_role" "flow_logs" {
  name = "autopilot-sandbox-flow-logs-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "vpc-flow-logs.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "flow_logs" {
  name = "write-flows"
  role = aws_iam_role.flow_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
    Resource = "${aws_cloudwatch_log_group.sandbox_flows.arn}:*" }]
  })
}

resource "aws_cloudwatch_log_metric_filter" "sandbox_rejects" {
  name           = "autopilot-sandbox-rejects-${var.env}"
  log_group_name = aws_cloudwatch_log_group.sandbox_flows.name
  pattern        = "REJECT"
  metric_transformation {
    name      = "SandboxRejectedFlows"
    namespace = "Autopilot/${var.env}"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "sandbox_rejects" {
  alarm_name          = "autopilot-sandbox-rejects-${var.env}"
  namespace           = "Autopilot/${var.env}"
  metric_name         = "SandboxRejectedFlows"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  alarm_description   = "A scan task tried to connect somewhere it may not: a parser bug may have been exploited (runbook: app-operations.md)."
}

resource "aws_subnet" "sandbox" {
  count             = 2
  vpc_id            = aws_vpc.sandbox.id
  availability_zone = local.azs[count.index]
  cidr_block        = cidrsubnet(var.sandbox_cidr, 8, count.index)
}

resource "aws_route_table" "sandbox" {
  vpc_id = aws_vpc.sandbox.id # local route only; no 0.0.0.0/0, no ::/0
}

resource "aws_route53_resolver_firewall_domain_list" "aws" {
  name    = "autopilot-sandbox-allow-${var.env}"
  domains = ["amazonaws.com.", "*.amazonaws.com."]
}

resource "aws_route53_resolver_firewall_domain_list" "all" {
  name    = "autopilot-sandbox-all-${var.env}"
  domains = ["*."]
}

resource "aws_route53_resolver_firewall_rule_group" "sandbox" {
  name = "autopilot-sandbox-${var.env}"
}

resource "aws_route53_resolver_firewall_rule" "allow_aws" {
  name                    = "allow-aws"
  action                  = "ALLOW"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.aws.id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.sandbox.id
  priority                = 100
}

# Blocked queries are counted by Route 53 Resolver DNS Firewall metrics.
resource "aws_route53_resolver_firewall_rule" "block_rest" {
  name                    = "block-rest"
  action                  = "BLOCK"
  block_response          = "NXDOMAIN"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.all.id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.sandbox.id
  priority                = 200
}

resource "aws_route53_resolver_firewall_rule_group_association" "sandbox" {
  name                   = "autopilot-sandbox-${var.env}"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.sandbox.id
  vpc_id                 = aws_vpc.sandbox.id
  priority               = 101
}

resource "aws_route_table_association" "sandbox" {
  count          = 2
  subnet_id      = aws_subnet.sandbox[count.index].id
  route_table_id = aws_route_table.sandbox.id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.sandbox.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.sandbox.id]
  # Only the scan bucket and ECR's image-layer bucket are reachable.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Principal = "*", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.scan.arn}/scan/*" },
      { Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:${data.aws_partition.this.partition}:s3:::prod-${var.region}-starport-layer-bucket/*" },
    ]
  })
}

resource "aws_security_group" "endpoints" {
  name   = "autopilot-endpoints-${var.env}"
  vpc_id = aws_vpc.sandbox.id
  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [aws_security_group.sandbox.id]
  }
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = toset(["ecr.api", "ecr.dkr", "logs"])
  vpc_id              = aws_vpc.sandbox.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.sandbox[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
}

resource "aws_security_group" "sandbox" {
  name   = "autopilot-sandbox-${var.env}"
  vpc_id = aws_vpc.sandbox.id
  # No ingress. Egress: HTTPS to S3 (prefix list) and to the endpoints, DNS to the resolver.
  egress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [aws_vpc_endpoint.s3.prefix_list_id]
  }
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = aws_subnet.sandbox[*].cidr_block
  }
  egress {
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["${cidrhost(var.sandbox_cidr, 2)}/32"]
  }
}

output "scan_task" { value = aws_ecs_task_definition.scan.arn }

resource "aws_ecs_cluster" "scan" {
  name = "autopilot-scan-${var.env}"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_iam_role" "scan_execution" {
  name = "autopilot-scan-exec-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "scan_execution" {
  role       = aws_iam_role.scan_execution.name
  policy_arn = "arn:${data.aws_partition.this.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_cloudwatch_log_group" "scan" {
  name              = "/autopilot/${var.env}/scan"
  retention_in_days = 14 # exit reasons only; the program never logs customer content
}

resource "aws_ecs_task_definition" "scan" {
  family                   = "autopilot-scan-${var.env}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 2048
  execution_role_arn       = aws_iam_role.scan_execution.arn # and no task_role_arn
  ephemeral_storage { size_in_gib = 21 }
  # No task role: the program reads and writes only through the presigned
  # links in its environment.
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([{
    name                   = "scan"
    image                  = var.scan_image
    essential              = true
    readonlyRootFilesystem = false # the archive is unpacked under /tmp
    user                   = "65532:65532"
    linuxParameters        = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
    stopTimeout            = 10
    logConfiguration = {
      logDriver = "awslogs"
      options   = { awslogs-group = aws_cloudwatch_log_group.scan.name, awslogs-region = var.region, awslogs-stream-prefix = "scan" }
    }
  }])
}
