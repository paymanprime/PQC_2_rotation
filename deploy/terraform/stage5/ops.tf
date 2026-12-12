data "aws_caller_identity" "me" {}

# --- Load balancer logs ------------------------------------------------------
# Access and connection logs hold client addresses; they are kept 30 days for
# abuse handling and then expire (the privacy page says so).

resource "aws_s3_bucket" "lb_logs" {
  bucket        = "selfcheck-lb-logs-${var.env}-${data.aws_caller_identity.me.account_id}"
  force_destroy = !var.deletion_protection
}

resource "aws_s3_bucket_public_access_block" "lb_logs" {
  bucket                  = aws_s3_bucket.lb_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "lb_logs" {
  bucket = aws_s3_bucket.lb_logs.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" } # load balancer logs require SSE-S3
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lb_logs" {
  bucket = aws_s3_bucket.lb_logs.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration { days = 30 }
  }
}

# Both regions predate August 2022, so log delivery is granted both to the
# region's Elastic Load Balancing account (var.elb_log_account, set per
# environment) and to the log delivery service principal.
resource "aws_s3_bucket_policy" "lb_logs" {
  bucket = aws_s3_bucket.lb_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "LoadBalancerLogDelivery"
        Effect    = "Allow"
        Principal = { AWS = "arn:${data.aws_partition.this.partition}:iam::${var.elb_log_account}:root", Service = "logdelivery.elasticloadbalancing.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.lb_logs.arn}/*"
      },
      {
        Sid       = "TLSOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.lb_logs.arn, "${aws_s3_bucket.lb_logs.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.lb_logs]
}

# --- The published egress addresses -------------------------------------------
# IPv4 probes leave through the NAT gateways' Elastic IPs. Each has the same
# forward name and a matching reverse (PTR) name, published on
# /about-probes; IPv6 probes leave from the VPC's /56, published there too.

resource "aws_route53_record" "probe" {
  zone_id = var.zone_id
  name    = local.probe_name
  type    = "A"
  ttl     = 3600
  records = aws_eip.egress[*].public_ip
}

resource "aws_eip_domain_name" "egress" {
  count         = local.nat_count
  allocation_id = aws_eip.egress[count.index].allocation_id
  domain_name   = local.probe_name
  depends_on    = [aws_route53_record.probe] # AWS checks the forward record first
}

moved {
  from = aws_eip_domain_name.egress
  to   = aws_eip_domain_name.egress[0]
}

# --- Alarms --------------------------------------------------------------------

resource "aws_sns_topic" "alerts" { name = "selfcheck-alerts-${var.env}" }

resource "aws_sns_topic_subscription" "alerts" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  nat_alarms = {
    for i, n in aws_nat_gateway.this : "nat-port-allocation-${i}" => {
      namespace = "AWS/NATGateway"
      metric    = "ErrorPortAllocation"
      stat      = "Sum"
      threshold = 0
      dims      = { NatGatewayId = n.id }
    }
  }
  alarms = merge(local.nat_alarms, {
    "alb-5xx" = {
      namespace = "AWS/ApplicationELB"
      metric    = "HTTPCode_ELB_5XX_Count"
      stat      = "Sum"
      threshold = 10
      dims      = { LoadBalancer = aws_lb.site.arn_suffix }
    }
    "unhealthy-targets" = {
      namespace = "AWS/ApplicationELB"
      metric    = "UnHealthyHostCount"
      stat      = "Maximum"
      threshold = 0
      dims      = { LoadBalancer = aws_lb.site.arn_suffix, TargetGroup = aws_lb_target_group.app.arn_suffix }
    }
    "db-cpu" = {
      namespace = "AWS/RDS"
      metric    = "CPUUtilization"
      stat      = "Average"
      threshold = 80
      dims      = { DBInstanceIdentifier = aws_db_instance.this.identifier }
    }
  })
}

moved {
  from = aws_cloudwatch_metric_alarm.this["nat-port-allocation"]
  to   = aws_cloudwatch_metric_alarm.this["nat-port-allocation-0"]
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each            = local.alarms
  alarm_name          = "selfcheck-${var.env}-${each.key}"
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  statistic           = each.value.stat
  dimensions          = each.value.dims
  period              = 60
  evaluation_periods  = 5
  datapoints_to_alarm = 3
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}

# Probe errors: every fresh check logs how many handshakes it made and how
# many failed for network reasons (timeout, refused, reset, other). A TLS
# alert is an answer, not a network failure, and is not counted.
locals { metric_namespace = "Selfcheck/${var.env}" }

resource "aws_cloudwatch_log_metric_filter" "handshakes" {
  name           = "handshakes"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "{ $.msg = \"check\" }"
  metric_transformation {
    name      = "Handshakes"
    namespace = local.metric_namespace
    value     = "$.handshakes"
  }
}

resource "aws_cloudwatch_log_metric_filter" "handshake_network_errors" {
  name           = "handshake-network-errors"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = "{ $.msg = \"check\" }"
  metric_transformation {
    name      = "HandshakeNetworkErrors"
    namespace = local.metric_namespace
    value     = "$.handshake_network_errors"
  }
}

resource "aws_cloudwatch_metric_alarm" "probe_errors" {
  alarm_name          = "selfcheck-${var.env}-probe-errors"
  alarm_description   = "Over 30% of handshakes failed for network reasons for 10 minutes. Check the NAT gateway and DNS before blaming targets."
  comparison_operator = "GreaterThanThreshold"
  threshold           = 30
  evaluation_periods  = 2
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
  metric_query {
    id          = "pct"
    expression  = "IF(total >= 20, 100 * failed / total, 0)" # ignore quiet periods
    label       = "Network-failed handshakes (%)"
    return_data = true
  }
  metric_query {
    id = "total"
    metric {
      namespace   = local.metric_namespace
      metric_name = "Handshakes"
      period      = 300
      stat        = "Sum"
    }
  }
  metric_query {
    id = "failed"
    metric {
      namespace   = local.metric_namespace
      metric_name = "HandshakeNetworkErrors"
      period      = 300
      stat        = "Sum"
    }
  }
}

# External uptime check: Route 53 health checkers ask the live service to
# check the service's own name and expect "pass" (exit criterion 1, every
# few minutes rather than only after a deploy). The verdict is among the
# first fields of the JSON, inside the 5,120 bytes a string match reads.
resource "aws_route53_health_check" "self" {
  count             = var.uptime_check ? 1 : 0
  fqdn              = var.domain
  port              = 443
  type              = "HTTPS_STR_MATCH"
  resource_path     = "/api/v0/check?host=${var.domain}"
  search_string     = "\"verdict\":\"pass\""
  request_interval  = 30
  failure_threshold = 3
  tags              = { Name = "selfcheck-${var.env}-self" }
}

resource "aws_cloudwatch_metric_alarm" "uptime" {
  count               = var.uptime_check ? 1 : 0
  alarm_name          = "selfcheck-${var.env}-uptime"
  alarm_description   = "The service's check of its own name did not pass. Treat as an outage."
  namespace           = "AWS/Route53"
  metric_name         = "HealthCheckStatus"
  dimensions          = { HealthCheckId = aws_route53_health_check.self[0].id }
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 3
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "missing"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}

output "egress_ips" { value = aws_eip.egress[*].public_ip }
output "egress_ipv6_prefix" { value = aws_vpc.this.ipv6_cidr_block }
output "egress_name" { value = local.probe_name }
output "alerts_topic" { value = aws_sns_topic.alerts.arn }
output "log_group" { value = aws_cloudwatch_log_group.app.name }
