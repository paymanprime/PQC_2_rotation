resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"
  certificate_arn   = aws_acm_certificate.api.arn
}

resource "aws_lb_listener" "legacy" {
  load_balancer_arn = aws_lb.old.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = aws_acm_certificate.old.arn
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"
}

resource "aws_lb_listener" "pq" {
  load_balancer_arn = aws_lb.new.arn
  port              = 443
  protocol          = "TLS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
}
