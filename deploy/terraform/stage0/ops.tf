resource "aws_s3_bucket" "lb_logs" {
  bucket = "selfcheck-lb-logs-${var.env}-${data.aws_caller_identity.me.account_id}"
}

data "aws_caller_identity" "me" {}

resource "aws_s3_bucket_lifecycle_configuration" "lb_logs" {
  bucket = aws_s3_bucket.lb_logs.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration { days = 30 }
  }
}

resource "aws_s3_bucket_policy" "lb_logs" {
  bucket = aws_s3_bucket.lb_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "logdelivery.elasticloadbalancing.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.lb_logs.arn}/*"
    }]
  })
}

resource "aws_sns_topic" "alerts" { name = "selfcheck-alerts-${var.env}" }

locals {
  alarms = {
    "alb-5xx" = {
      namespace = "AWS/ApplicationELB", metric = "HTTPCode_ELB_5XX_Count", stat = "Sum", threshold = 10,
      dims = { LoadBalancer = aws_lb.site.arn_suffix }
    }
    "unhealthy-targets" = {
      namespace = "AWS/ApplicationELB", metric = "UnHealthyHostCount", stat = "Maximum", threshold = 0,
      dims = { LoadBalancer = aws_lb.site.arn_suffix, TargetGroup = aws_lb_target_group.app.arn_suffix }
    }
    "nat-port-allocation" = {
      namespace = "AWS/NATGateway", metric = "ErrorPortAllocation", stat = "Sum", threshold = 0,
      dims = { NatGatewayId = aws_nat_gateway.this.id }
    }
  }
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
}

output "egress_ip" { value = aws_eip.egress.public_ip }
