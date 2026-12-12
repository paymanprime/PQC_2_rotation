data "aws_availability_zones" "up" { state = "available" }

locals {
  azs = slice(data.aws_availability_zones.up.names, 0, 2)
}

resource "aws_vpc" "this" {
  cidr_block                       = var.vpc_cidr
  enable_dns_support               = true
  enable_dns_hostnames             = true
  assign_generated_ipv6_cidr_block = true # Stage 1: IPv6 probes, and a dual-stack load balancer
}

resource "aws_internet_gateway" "this" { vpc_id = aws_vpc.this.id }

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  availability_zone = local.azs[count.index]
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index) # 10.20.0.0/24, 10.20.1.0/24
  ipv6_cidr_block   = cidrsubnet(aws_vpc.this.ipv6_cidr_block, 8, count.index)
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  availability_zone = local.azs[count.index]
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 10 + count.index) # 10.20.10.0/24, 10.20.11.0/24
  ipv6_cidr_block   = cidrsubnet(aws_vpc.this.ipv6_cidr_block, 8, 10 + count.index)
}

# Stage 1: one NAT gateway and Elastic IP per zone in production, so a zone
# outage no longer stops probing (staging keeps one, to save cost). Both
# addresses have the same forward and reverse name and are published on the
# "about our probes" page. A NAT gateway allows 55,000 simultaneous
# connections to each destination, far above our per-address limits.
locals {
  nat_count = var.env == "prod" ? 2 : 1
}

resource "aws_eip" "egress" {
  count  = local.nat_count
  domain = "vpc"
}

resource "aws_nat_gateway" "this" {
  count         = local.nat_count
  allocation_id = aws_eip.egress[count.index].id
  subnet_id     = aws_subnet.public[count.index].id
  depends_on    = [aws_internet_gateway.this]
}

# The Stage 0 gateway and address become the first of each list, so the
# published address does not change.
moved {
  from = aws_eip.egress
  to   = aws_eip.egress[0]
}

moved {
  from = aws_nat_gateway.this
  to   = aws_nat_gateway.this[0]
}

# IPv6 egress needs no NAT: an egress-only gateway lets tasks connect out
# and nothing connect in. IPv6 probes leave from the tasks' own addresses
# in the VPC's /56, which the about-probes page publishes.
resource "aws_egress_only_internet_gateway" "this" { vpc_id = aws_vpc.this.id }

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  route {
    ipv6_cidr_block = "::/0"
    gateway_id      = aws_internet_gateway.this.id
  }
}

# One private route table per zone, each to its own zone's NAT gateway
# (staging: both to the one).
resource "aws_route_table" "private" {
  count  = 2
  vpc_id = aws_vpc.this.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.this[min(count.index, local.nat_count - 1)].id
  }
  route {
    ipv6_cidr_block        = "::/0"
    egress_only_gateway_id = aws_egress_only_internet_gateway.this.id
  }
}

moved {
  from = aws_route_table.private
  to   = aws_route_table.private[0]
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private[count.index].id
}

# Second layer behind the in-process guard: the probe subnets may not start
# connections to private ranges, nor over IPv6 to unique-local addresses or
# to the VPC's own addresses. NACLs are stateless, so return traffic on
# ephemeral ports is allowed explicitly. NACLs do not filter traffic to the
# VPC resolver, instance metadata or ECS task metadata endpoints; the
# in-process guard, and the absence of a task role on the probing tasks,
# cover those. The database and the internal check API are inside the VPC
# range, so rule 100 (out) and rule 200 (in) already admit them at this
# layer; security groups admit only the right tasks.
resource "aws_network_acl" "private" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = aws_subnet.private[*].id

  # Outbound: the ALB's health checks and responses go back into the VPC on
  # ephemeral ports; probes go out on 443 to public addresses only.
  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    cidr_block = var.vpc_cidr
    from_port  = 1024
    to_port    = 65535
  }
  dynamic "egress" {
    for_each = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"]
    content {
      rule_no    = 110 + egress.key
      action     = "deny"
      protocol   = "-1"
      cidr_block = egress.value
      from_port  = 0
      to_port    = 0
    }
  }
  egress {
    rule_no    = 200
    action     = "allow"
    protocol   = "tcp"
    cidr_block = "0.0.0.0/0"
    from_port  = 443
    to_port    = 443
  }
  egress {
    rule_no         = 205
    action          = "deny"
    protocol        = "-1"
    ipv6_cidr_block = "fc00::/7"
    from_port       = 0
    to_port         = 0
  }
  egress {
    rule_no         = 206
    action          = "deny"
    protocol        = "-1"
    ipv6_cidr_block = aws_vpc.this.ipv6_cidr_block
    from_port       = 0
    to_port         = 0
  }
  egress {
    rule_no         = 210
    action          = "allow"
    protocol        = "tcp"
    ipv6_cidr_block = "::/0"
    from_port       = 443
    to_port         = 443
  }

  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    cidr_block = var.vpc_cidr
    from_port  = 8080
    to_port    = 8080
  }
  ingress {
    rule_no    = 200
    action     = "allow"
    protocol   = "tcp"
    cidr_block = "0.0.0.0/0"
    from_port  = 1024
    to_port    = 65535
  }
  ingress {
    rule_no         = 210
    action          = "allow"
    protocol        = "tcp"
    ipv6_cidr_block = "::/0"
    from_port       = 1024
    to_port         = 65535
  }
}
