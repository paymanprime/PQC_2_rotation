# The interoperability lab (S2.1a) and the load-balancer policy twin (S2.6),
# in the lab account: no path to production, no peering, nothing in it
# holds production credentials. Applied by hand by an engineer (the lab
# account grants engineers write access); its state is separate from the
# service's.
#
#   terraform init -backend-config="bucket=<lab state bucket>" -backend-config="key=lab/terraform.tfstate"
#   terraform apply -var twin_domain=twin.lab.example.com -var zone_id=<lab zone>
#
# Then, on the host (Session Manager), deploy/lab/README.md runs the matrix.
# From Stage 3 the host also runs the monthly rollback rehearsal on its own
# schedule (rehearsal, below), and keeps the runs in the rehearsal bucket.
# From Stage 5 (S5.7) rehearsals run in Firecracker microVMs on a c8i host
# with nested virtualization; lab_isolation = "gvisor" keeps the Stage 2-4
# runtime for the cut-over weeks.

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.73" } # nested virtualization needs >= 6.33
  }
  backend "s3" {
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"
  default_tags { tags = { service = "autopilot-lab", stage = "5" } }
}

variable "env" {
  description = "Label for names; the lab account holds one lab"
  type        = string
  default     = "lab"
}

variable "zone_id" {
  description = "Route 53 zone in the lab account that holds twin_domain (a subdomain delegated from the main zone)"
  type        = string
}

variable "twin_domain" {
  description = "Name on the twin's certificate, such as twin.lab.example.com"
  type        = string
}

variable "lab_cidr" {
  type    = string
  default = "10.40.0.0/16"
}

variable "lab_instance_type" {
  type    = string
  default = "c8i.large" # Stage 5: 8th-generation Intel, where nested virtualization is documented
}

variable "lab_isolation" {
  type    = string
  default = "microvm"
  validation {
    condition     = contains(["gvisor", "microvm"], var.lab_isolation)
    error_message = "lab_isolation is gvisor or microvm."
  }
}

variable "firecracker_release" {
  type    = string
  default = "v1.15.1" # pinned; microvm.CheckVersion refuses releases with known escapes
}

variable "gvisor_release" {
  type    = string
  default = "20251201" # pinned; the bootstrap checks the published SHA-512
}

variable "repo_url" {
  description = "The repository the host checks out to build the lab image (public: the host holds no credentials)"
  type        = string
  default     = "https://github.com/paymanprime/rotation_pqc.git"
}

data "aws_caller_identity" "me" {}

data "aws_partition" "this" {}

data "aws_availability_zones" "up" { state = "available" }

locals {
  azs = slice(data.aws_availability_zones.up.names, 0, 2)
}

resource "aws_vpc" "lab" {
  cidr_block           = var.lab_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
}

resource "aws_internet_gateway" "lab" { vpc_id = aws_vpc.lab.id }

resource "aws_subnet" "lab" {
  count                   = 2
  vpc_id                  = aws_vpc.lab.id
  availability_zone       = local.azs[count.index]
  cidr_block              = cidrsubnet(var.lab_cidr, 8, count.index)
  map_public_ip_on_launch = true
}

resource "aws_route_table" "lab" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}

resource "aws_route_table_association" "lab" {
  count          = 2
  subnet_id      = aws_subnet.lab[count.index].id
  route_table_id = aws_route_table.lab.id
}

# No ingress at all: operators reach the host through Session Manager.
resource "aws_security_group" "lab_host" {
  name   = "autopilot-lab-host-${var.env}"
  vpc_id = aws_vpc.lab.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role" "lab_host" {
  name = "autopilot-lab-host-${var.env}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "lab_ssm" {
  role       = aws_iam_role.lab_host.name
  policy_arn = "arn:${data.aws_partition.this.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "lab_host" {
  name = "autopilot-lab-host-${var.env}"
  role = aws_iam_role.lab_host.name
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "lab" {
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.lab_instance_type
  subnet_id              = aws_subnet.lab[0].id
  vpc_security_group_ids = [aws_security_group.lab_host.id]
  iam_instance_profile   = aws_iam_instance_profile.lab_host.name
  # /dev/kvm inside the instance, for Firecracker. Changing it stops and
  # starts the instance.
  cpu_options {
    nested_virtualization = var.lab_isolation == "microvm" ? "enabled" : "disabled"
  }
  metadata_options {
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1          # containers on the host cannot reach it
  }
  root_block_device {
    volume_size = 60
    volume_type = "gp3"
    encrypted   = true
  }
  # Docker for the peer images; gVisor (runsc) as the runtime for peers,
  # so an old, vulnerable peer build is not a path to the host.
  user_data = <<-SH
    #!/bin/bash
    set -euo pipefail
    dnf install -y docker git golang
    cd /tmp
    base=https://storage.googleapis.com/gvisor/releases/release/${var.gvisor_release}/x86_64
    for f in runsc containerd-shim-runsc-v1; do
      curl -fsSLO "$base/$f" && curl -fsSLO "$base/$f.sha512"
      sha512sum -c "$f.sha512"
      install -m 0755 "$f" /usr/local/bin/
    done
    /usr/local/bin/runsc install
    if [ "${var.lab_isolation}" = microvm ]; then
      fc=https://github.com/firecracker-microvm/firecracker/releases/download/${var.firecracker_release}
      t=firecracker-${var.firecracker_release}-x86_64.tgz
      curl -fsSLO "$fc/$t" && curl -fsSLO "$fc/$t.sha256.txt"
      sha256sum -c "$t.sha256.txt"
      tar -xzf "$t"
      install -m 0755 release-${var.firecracker_release}-x86_64/firecracker-${var.firecracker_release}-x86_64 /usr/local/bin/firecracker
      install -m 0755 release-${var.firecracker_release}-x86_64/jailer-${var.firecracker_release}-x86_64 /usr/local/bin/jailer
      test -c /dev/kvm # fail the bootstrap, loudly, if nested virtualization is off
      groupadd -r -g 10007 labvm && useradd -r -u 10007 -g labvm -s /sbin/nologin labvm
      install -d -m 0750 -o root -g labvm /srv/jailer /var/lib/lab/jobs
    fi
    systemctl enable --now docker
    usermod -aG docker ssm-user || true
    git clone --quiet ${var.repo_url} /opt/autopilot
  SH
  tags = { Name = "autopilot-lab-${var.env}" }
}

output "lab_host" { value = aws_instance.lab.id }

# S3.8: the monthly rollback rehearsal. On the first Tuesday of each month
# at 02:00 UTC, EventBridge Scheduler sends one Session Manager command to
# the lab host: deploy/lab/rehearse.sh builds the lab image from the
# checkout and runs every template with -where lab. The runs go to a dated
# directory on the host and to this bucket; a person reviews and commits
# them (deploy/lab/README.md).
resource "aws_s3_bucket" "rehearsal" {
  bucket = "autopilot-lab-rehearsal-${var.env}-${data.aws_caller_identity.me.account_id}"
}

resource "aws_s3_bucket_public_access_block" "rehearsal" {
  bucket                  = aws_s3_bucket.rehearsal.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "rehearsal" {
  bucket = aws_s3_bucket.rehearsal.id
  rule { object_ownership = "BucketOwnerEnforced" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "rehearsal" {
  bucket = aws_s3_bucket.rehearsal.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_iam_role_policy" "lab_rehearsal_results" {
  name = "rehearsal-results"
  role = aws_iam_role.lab_host.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:PutObject", Resource = "${aws_s3_bucket.rehearsal.arn}/rehearsal/*" }]
  })
}

resource "aws_iam_role" "rehearsal_scheduler" {
  name = "autopilot-rehearsal-scheduler-${var.env}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Principal = { Service = "scheduler.amazonaws.com" }, Action = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.me.account_id } }
    }]
  })
}

# The scheduler may send one document to one instance, and nothing else.
resource "aws_iam_role_policy" "rehearsal_scheduler" {
  name = "send-the-rehearsal"
  role = aws_iam_role.rehearsal_scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "ssm:SendCommand"
      Resource = ["arn:aws:ssm:us-east-1::document/AWS-RunShellScript", aws_instance.lab.arn]
    }]
  })
}

resource "aws_scheduler_schedule" "rehearsal" {
  name                         = "autopilot-rehearsal-${var.env}"
  schedule_expression          = "cron(0 2 ? * TUE#1 *)"
  schedule_expression_timezone = "UTC"
  flexible_time_window { mode = "OFF" }
  target {
    arn      = "arn:aws:scheduler:::aws-sdk:ssm:sendCommand"
    role_arn = aws_iam_role.rehearsal_scheduler.arn
    input = jsonencode({
      DocumentName = "AWS-RunShellScript"
      InstanceIds  = [aws_instance.lab.id]
      Comment      = "Monthly rollback rehearsal"
      Parameters = {
        commands         = ["/opt/autopilot/deploy/lab/rehearse.sh /opt/autopilot ${aws_s3_bucket.rehearsal.id}"]
        executionTimeout = ["3600"]
      }
    })
  }
}

output "rehearsal_bucket" { value = aws_s3_bucket.rehearsal.id }

# The policy twin: one ALB, one HTTPS listener per security policy, each
# answering with a fixed response. The matrix runs every peer against
# every listener through the recorder before a policy change is offered.
locals {
  twin_policies = [
    # The API default, then each current policy followed by its post-quantum
    # twin; kept equal to the template table by TestTwinCoversTemplates.
    "ELBSecurityPolicy-2016-08",
    "ELBSecurityPolicy-TLS13-1-2-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-2021-06",
    "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04",
    "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
  ]
}

resource "aws_acm_certificate" "twin" {
  domain_name       = var.twin_domain
  validation_method = "DNS"
  key_algorithm     = "EC_secp384r1"
  lifecycle { create_before_destroy = true }
}

resource "aws_route53_record" "twin_validation" {
  for_each = { for o in aws_acm_certificate.twin.domain_validation_options : o.domain_name => o }
  zone_id  = var.zone_id
  name     = each.value.resource_record_name
  type     = each.value.resource_record_type
  records  = [each.value.resource_record_value]
  ttl      = 300
}

resource "aws_acm_certificate_validation" "twin" {
  certificate_arn         = aws_acm_certificate.twin.arn
  validation_record_fqdns = [for r in aws_route53_record.twin_validation : r.fqdn]
}

resource "aws_security_group" "twin" {
  name   = "autopilot-twin-${var.env}"
  vpc_id = aws_vpc.lab.id
  ingress {
    description     = "the lab host only"
    from_port       = 8443
    to_port         = 8443 + length(local.twin_policies) - 1
    protocol        = "tcp"
    security_groups = [aws_security_group.lab_host.id]
  }
}

resource "aws_lb" "twin" {
  name               = "autopilot-twin-${var.env}"
  load_balancer_type = "application"
  internal           = true # reached from the lab host inside the lab VPC
  subnets            = aws_subnet.lab[*].id
  security_groups    = [aws_security_group.twin.id]
}

resource "aws_lb_listener" "twin" {
  count             = length(local.twin_policies)
  load_balancer_arn = aws_lb.twin.arn
  port              = 8443 + count.index
  protocol          = "HTTPS"
  ssl_policy        = local.twin_policies[count.index]
  certificate_arn   = aws_acm_certificate_validation.twin.certificate_arn
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = local.twin_policies[count.index]
      status_code  = "200"
    }
  }
}

output "twin_listeners" {
  value = { for i, p in local.twin_policies : p => "${aws_lb.twin.dns_name}:${8443 + i}" }
}
