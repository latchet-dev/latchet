data "aws_region" "current" {}

data "aws_ec2_instance_type" "this" {
  instance_type = var.instance_type
}

locals {
  arch = contains(data.aws_ec2_instance_type.this.supported_architectures, "arm64") ? "arm64" : "x86_64"
  names = [
    for i in range(var.router_count) :
    var.router_count == 1 ? var.name : "${var.name}-${i + 1}"
  ]
  tags = merge(var.tags, { "managed-by" = "terraform", "latchet-role" = "router" })
}

# The AMI id is public; the secret is never read by Terraform.
data "aws_ssm_parameter" "ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-${local.arch}"
}

resource "aws_security_group" "router" {
  name_prefix = "${var.name}-"
  description = "Latchet router: no inbound, outbound TCP and UDP only"
  vpc_id      = var.vpc_id
  tags        = merge(local.tags, { Name = var.name })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_egress_rule" "tcp" {
  security_group_id = aws_security_group.router.id
  description       = "TCP to anywhere"
  ip_protocol       = "tcp"
  from_port         = 0
  to_port           = 65535
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "udp" {
  security_group_id = aws_security_group.router.id
  description       = "UDP to anywhere"
  ip_protocol       = "udp"
  from_port         = 0
  to_port           = 65535
  cidr_ipv4         = "0.0.0.0/0"
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "join_key" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.join_key_secret_arn]
  }

  dynamic "statement" {
    for_each = var.join_key_kms_key_arn == "" ? [] : [1]
    content {
      actions   = ["kms:Decrypt"]
      resources = [var.join_key_kms_key_arn]
    }
  }
}

resource "aws_iam_role" "router" {
  name_prefix        = "${var.name}-"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = local.tags
}

resource "aws_iam_role_policy" "join_key" {
  name   = "read-join-key"
  role   = aws_iam_role.router.id
  policy = data.aws_iam_policy_document.join_key.json
}

resource "aws_iam_instance_profile" "router" {
  name_prefix = "${var.name}-"
  role        = aws_iam_role.router.name
  tags        = local.tags
}

resource "aws_instance" "router" {
  count = var.router_count

  ami                         = data.aws_ssm_parameter.ami.insecure_value
  instance_type               = var.instance_type
  subnet_id                   = element(var.subnet_ids, count.index)
  vpc_security_group_ids      = [aws_security_group.router.id]
  iam_instance_profile        = aws_iam_instance_profile.router.name
  associate_public_ip_address = var.assign_public_ip

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    node_name  = local.names[count.index]
    region     = data.aws_region.current.name
    secret_arn = var.join_key_secret_arn
    version    = var.latchet_version
  })
  user_data_replace_on_change = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_gb
    encrypted   = true
  }

  tags = merge(local.tags, { Name = local.names[count.index] })

  lifecycle {
    # A new AMI release must not replace a running router and its node identity.
    ignore_changes = [ami]
  }
}
