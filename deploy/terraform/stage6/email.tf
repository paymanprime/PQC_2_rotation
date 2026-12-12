# E-mail for alerts: Amazon SES, sending as <mail_from>@<domain> with Easy
# DKIM, a custom MAIL FROM domain (bounce.<domain>) with its own MX and SPF
# records, and DMARC at p=reject. The configuration set suppresses an
# address after a bounce or a complaint, so we stop mailing it without code.
# New SES accounts start in the sandbox; production access is requested by
# hand once the identity is verified (docs/runbooks.md).

locals {
  mail_from_address = "${var.mail_from}@${var.domain}"
  bounce_domain     = "bounce.${var.domain}"
}

resource "aws_sesv2_configuration_set" "alerts" {
  configuration_set_name = "selfcheck-${var.env}"
  delivery_options {
    tls_policy = "REQUIRE" # alerts carry links that act on a watch; never send them in clear text
  }
  reputation_options {
    reputation_metrics_enabled = true
  }
  sending_options {
    sending_enabled = true
  }
  suppression_options {
    suppressed_reasons = ["BOUNCE", "COMPLAINT"]
  }
}

resource "aws_sesv2_email_identity" "domain" {
  email_identity         = var.domain
  configuration_set_name = aws_sesv2_configuration_set.alerts.configuration_set_name
}

resource "aws_route53_record" "dkim" {
  count   = 3
  zone_id = var.zone_id
  name    = "${aws_sesv2_email_identity.domain.dkim_signing_attributes[0].tokens[count.index]}._domainkey.${var.domain}"
  type    = "CNAME"
  ttl     = 1800
  records = ["${aws_sesv2_email_identity.domain.dkim_signing_attributes[0].tokens[count.index]}.dkim.amazonses.com"]
}

resource "aws_sesv2_email_identity_mail_from_attributes" "domain" {
  email_identity         = aws_sesv2_email_identity.domain.email_identity
  mail_from_domain       = local.bounce_domain
  behavior_on_mx_failure = "REJECT_MESSAGE"
}

resource "aws_route53_record" "bounce_mx" {
  zone_id = var.zone_id
  name    = local.bounce_domain
  type    = "MX"
  ttl     = 1800
  records = ["10 feedback-smtp.${var.region}.amazonses.com"]
}

resource "aws_route53_record" "bounce_spf" {
  zone_id = var.zone_id
  name    = local.bounce_domain
  type    = "TXT"
  ttl     = 1800
  records = ["v=spf1 include:amazonses.com -all"]
}

resource "aws_route53_record" "dmarc" {
  zone_id = var.zone_id
  name    = "_dmarc.${var.domain}"
  type    = "TXT"
  ttl     = 1800
  records = [var.abuse_email != "" ? "v=DMARC1; p=reject; adkim=s; rua=mailto:${var.abuse_email}" : "v=DMARC1; p=reject; adkim=s"]
}

output "mail_from" { value = local.mail_from_address }
