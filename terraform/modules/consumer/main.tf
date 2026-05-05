################################################################################
# AVA JWT Key Fetcher — Consumer Module
#
# Deploys the Lambda Interface VPC Endpoint with an endpoint policy scoped
# to the fetcher ARN, plus a security group allowing HTTPS (443) from the
# VPC CIDR.
#
# Does NOT create a VPC, IGW, NAT, or IAM roles. The workload's existing
# execution role must include lambda:InvokeFunction on the fetcher ARN.
#
# Equivalent to infra/consumer_stack/stack.py (CDK).
################################################################################

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

# ---------------------------------------------------------------------------
# Variables
# ---------------------------------------------------------------------------

variable "fetcher_function_arn" {
  description = "Full ARN of the fetcher Lambda function deployed by the fetcher module."
  type        = string
}

variable "vpc_id" {
  description = "ID of the existing air-gapped VPC."
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR block of the existing VPC. Used to scope the security group ingress rule."
  type        = string
}

variable "subnet_ids" {
  description = "Subnet IDs where the Lambda VPC Endpoint ENIs will be placed."
  type        = list(string)
}

# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------

data "aws_region" "current" {}

# ---------------------------------------------------------------------------
# Security group — HTTPS (443) from VPC CIDR only
# ---------------------------------------------------------------------------

resource "aws_security_group" "vpce" {
  name_prefix = "ava-fetcher-vpce-"
  description = "Allow HTTPS to Lambda VPCE ENIs from VPC workloads"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTPS from VPC CIDR to VPCE ENIs"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  # No egress rules — VPCE ENIs only need inbound.

  tags = {
    Name = "ava-fetcher-vpce-sg"
  }
}

# ---------------------------------------------------------------------------
# Interface VPC Endpoint for Lambda
# ---------------------------------------------------------------------------

resource "aws_vpc_endpoint" "lambda" {
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.id}.lambda"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.subnet_ids
  security_group_ids  = [aws_security_group.vpce.id]
  private_dns_enabled = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowFetcherInvokeOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = "lambda:InvokeFunction"
      Resource  = var.fetcher_function_arn
    }]
  })

  tags = {
    Name = "ava-fetcher-lambda-vpce"
  }
}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

output "vpc_endpoint_id" {
  description = "ID of the Lambda Interface VPC Endpoint."
  value       = aws_vpc_endpoint.lambda.id
}

output "security_group_id" {
  description = "ID of the VPCE security group."
  value       = aws_security_group.vpce.id
}
