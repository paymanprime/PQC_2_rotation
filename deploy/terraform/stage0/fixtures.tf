# Staging fixtures (Stage 0 plan, Table 20): endpoints we control, so that
# every verdict has a known right answer on the real internet. They exist
# only when var.fixtures is true (staging), and can be removed after the
# validation by setting it back to false. deploy/validation/fixtures.json
# lists the expected results; `go run ./cmd/validate fixtures` checks them.
#
#   p256.fixtures.<domain>        ACM EC_prime256v1  -> fail, hybrid
#   p384.fixtures.<domain>        ACM EC_secp384r1   -> pass, hybrid
#   rsa.fixtures.<domain>         ACM RSA_2048       -> pass, hybrid
#   classical.fixtures.<domain>   pre-hybrid policy  -> pass, classical only
#   incomplete.fixtures.<domain>  leaf only (LE)     -> incomplete

locals {
  fx_domain = "fixtures.${var.domain}"
  fx_certs = var.fixtures ? {
    p256      = { key = "EC_prime256v1", lb = "pq" }
    p384      = { key = "EC_secp384r1", lb = "pq" }
    rsa       = { key = "RSA_2048", lb = "pq" }
    classical = { key = "EC_secp384r1", lb = "classical" }
  } : {}
  fx_lbs = var.fixtures ? {
    # Hybrid post-quantum policy, as on the service itself.
    pq = { policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", default_cert = "p384" }
    # A TLS 1.3 and 1.2 policy from before hybrid key exchange.
    classical = { policy = "ELBSecurityPolicy-TLS13-1-2-2021-06", default_cert = "classical" }
  } : {}
}

resource "aws_acm_certificate" "fx" {
  for_each          = local.fx_certs
  domain_name       = "${each.key}.${local.fx_domain}"
  validation_method = "DNS"
  key_algorithm     = each.value.key
  lifecycle { create_before_destroy = true }
}

resource "aws_route53_record" "fx_validation" {
  for_each = {
    for o in flatten([for c in aws_acm_certificate.fx : tolist(c.domain_validation_options)]) : o.domain_name => o
  }
  zone_id = var.zone_id
  name    = each.value.resource_record_name
  type    = each.value.resource_record_type
  records = [each.value.resource_record_value]
  ttl     = 300
}

resource "aws_acm_certificate_validation" "fx" {
  for_each                = aws_acm_certificate.fx
  certificate_arn         = each.value.arn
  validation_record_fqdns = [aws_route53_record.fx_validation[each.value.domain_name].fqdn]
}

resource "aws_security_group" "fx_alb" {
  count  = var.fixtures ? 1 : 0
  name   = "selfcheck-fixtures-alb-${var.env}"
  vpc_id = aws_vpc.this.id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_lb" "fx" {
  for_each                   = local.fx_lbs
  name                       = "selfcheck-fx-${each.key}-${var.env}"
  load_balancer_type         = "application"
  subnets                    = aws_subnet.public[*].id
  security_groups            = [aws_security_group.fx_alb[0].id]
  drop_invalid_header_fields = true
  enable_deletion_protection = false
}

resource "aws_lb_listener" "fx" {
  for_each          = local.fx_lbs
  load_balancer_arn = aws_lb.fx[each.key].arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = each.value.policy
  certificate_arn   = aws_acm_certificate_validation.fx[each.value.default_cert].certificate_arn
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Rotation autopilot test fixture. Nothing to see here.\n"
      status_code  = "200"
    }
  }
}

# The load balancer picks the certificate whose name matches the client's SNI.
resource "aws_lb_listener_certificate" "fx" {
  for_each        = { for k, v in local.fx_certs : k => v if v.lb == "pq" && k != local.fx_lbs["pq"].default_cert }
  listener_arn    = aws_lb_listener.fx["pq"].arn
  certificate_arn = aws_acm_certificate_validation.fx[each.key].certificate_arn
}

resource "aws_route53_record" "fx" {
  for_each = local.fx_certs
  zone_id  = var.zone_id
  name     = "${each.key}.${local.fx_domain}"
  type     = "A"
  alias {
    name                   = aws_lb.fx[each.value.lb].dns_name
    zone_id                = aws_lb.fx[each.value.lb].zone_id
    evaluate_target_health = false
  }
}

# --- Incomplete chain: a small instance that serves its Let's Encrypt leaf
# without the intermediate (nginx pointed at cert.pem, not fullchain.pem).

data "aws_ssm_parameter" "al2023_arm" {
  count = var.fixtures ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_security_group" "fx_incomplete" {
  count  = var.fixtures ? 1 : 0
  name   = "selfcheck-fixture-incomplete-${var.env}"
  vpc_id = aws_vpc.this.id
  ingress {
    description = "ACME HTTP-01 challenge"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    description = "packages and ACME"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    description = "package mirrors over HTTP"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_eip" "fx_incomplete" {
  count  = var.fixtures ? 1 : 0
  domain = "vpc"
}

resource "aws_route53_record" "fx_incomplete" {
  count   = var.fixtures ? 1 : 0
  zone_id = var.zone_id
  name    = "incomplete.${local.fx_domain}"
  type    = "A"
  ttl     = 300
  records = [aws_eip.fx_incomplete[0].public_ip]
}

# The service's own CAA record allows only Amazon; this name needs Let's Encrypt.
resource "aws_route53_record" "fx_incomplete_caa" {
  count   = var.fixtures ? 1 : 0
  zone_id = var.zone_id
  name    = "incomplete.${local.fx_domain}"
  type    = "CAA"
  ttl     = 300
  records = ["0 issue \"letsencrypt.org\""]
}

resource "aws_instance" "fx_incomplete" {
  count                       = var.fixtures ? 1 : 0
  ami                         = data.aws_ssm_parameter.al2023_arm[0].insecure_value
  instance_type               = "t4g.nano"
  subnet_id                   = aws_subnet.public[0].id
  vpc_security_group_ids      = [aws_security_group.fx_incomplete[0].id]
  associate_public_ip_address = false
  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }
  root_block_device {
    encrypted   = true
    volume_size = 8
  }
  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/fixture-incomplete.sh", {
    host  = "incomplete.${local.fx_domain}"
    email = var.fixtures_acme_email
  })
  tags       = { Name = "selfcheck-fixture-incomplete-${var.env}" }
  depends_on = [aws_route53_record.fx_incomplete, aws_route53_record.fx_incomplete_caa]
}

resource "aws_eip_association" "fx_incomplete" {
  count         = var.fixtures ? 1 : 0
  instance_id   = aws_instance.fx_incomplete[0].id
  allocation_id = aws_eip.fx_incomplete[0].id
}

output "fixtures" {
  value = var.fixtures ? concat([for k, _ in local.fx_certs : "${k}.${local.fx_domain}"], ["incomplete.${local.fx_domain}"]) : []
}
