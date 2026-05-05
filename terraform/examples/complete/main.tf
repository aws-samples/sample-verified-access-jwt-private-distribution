################################################################################
# Example: Complete deployment of both fetcher and consumer modules
#
# This example shows how to deploy both modules. In practice, the fetcher
# and consumer modules are deployed in separate accounts/configurations.
#
# Usage:
#   cd terraform/examples/complete
#   terraform init
#   terraform plan -var-file=terraform.tfvars
#   terraform apply -var-file=terraform.tfvars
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

variable "consumer_principal_arns" {
  description = "IAM principal ARNs permitted to invoke the fetcher."
  type        = list(string)
}

variable "vpc_id" {
  description = "ID of the existing air-gapped VPC for the consumer side."
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR block of the existing VPC."
  type        = string
}

variable "subnet_ids" {
  description = "Subnet IDs for the Lambda VPC Endpoint ENIs."
  type        = list(string)
}

# ---------------------------------------------------------------------------
# Fetcher module (producer side)
# ---------------------------------------------------------------------------

module "fetcher" {
  source = "../../modules/fetcher"

  consumer_principal_arns = var.consumer_principal_arns
  handler_source_dir      = "../../../src/fetcher"
}

# ---------------------------------------------------------------------------
# Consumer module (consumer side)
# ---------------------------------------------------------------------------

module "consumer" {
  source = "../../modules/consumer"

  fetcher_function_arn = module.fetcher.fetcher_function_arn
  vpc_id               = var.vpc_id
  vpc_cidr             = var.vpc_cidr
  subnet_ids           = var.subnet_ids
}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

output "fetcher_function_arn" {
  value = module.fetcher.fetcher_function_arn
}

output "vpc_endpoint_id" {
  value = module.consumer.vpc_endpoint_id
}
