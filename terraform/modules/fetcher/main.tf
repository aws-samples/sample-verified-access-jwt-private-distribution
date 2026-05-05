################################################################################
# AVA JWT Key Fetcher — Producer Module
#
# Deploys the fetcher Lambda (python3.14, arm64, stdlib-only, no VPC) and
# grants lambda:InvokeFunction to each consumer principal ARN.
#
# Equivalent to infra/fetcher_stack/stack.py (CDK).
################################################################################

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.0"
    }
  }
}

# ---------------------------------------------------------------------------
# Variables
# ---------------------------------------------------------------------------

variable "consumer_principal_arns" {
  description = "IAM principal ARNs (roles or users) permitted to invoke the fetcher. Must be non-empty."
  type        = list(string)

  validation {
    condition     = length(var.consumer_principal_arns) > 0
    error_message = "consumer_principal_arns must not be empty."
  }

  validation {
    condition     = alltrue([for arn in var.consumer_principal_arns : can(regex("^arn:aws:iam::\\d{12}:(role|user)/.+$", arn))])
    error_message = "Each consumer_principal_arn must match ^arn:aws:iam::<account>:(role|user)/<name>."
  }
}

variable "handler_source_dir" {
  description = "Path to the fetcher handler source directory (containing handler.py and der.py)."
  type        = string
  default     = "../../../src/fetcher"
}

variable "function_name" {
  description = "Name for the Lambda function. Defaults to ava-jwt-key-fetcher."
  type        = string
  default     = "ava-jwt-key-fetcher"
}

# ---------------------------------------------------------------------------
# Lambda deployment package
# ---------------------------------------------------------------------------

data "archive_file" "fetcher_code" {
  type        = "zip"
  source_dir  = var.handler_source_dir
  output_path = "${path.module}/.build/fetcher.zip"
  excludes    = ["__pycache__", "*.pyc"]
}

# ---------------------------------------------------------------------------
# IAM execution role — AWSLambdaBasicExecutionRole only
# ---------------------------------------------------------------------------

resource "aws_iam_role" "fetcher_execution" {
  name = "${var.function_name}-execution"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "basic_execution" {
  role       = aws_iam_role.fetcher_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# ---------------------------------------------------------------------------
# Lambda function
# ---------------------------------------------------------------------------

resource "aws_lambda_function" "fetcher" {
  function_name = var.function_name
  role          = aws_iam_role.fetcher_execution.arn
  handler       = "handler.handler"
  runtime       = "python3.14"
  architectures = ["arm64"]
  timeout       = 10
  memory_size   = 256

  filename         = data.archive_file.fetcher_code.output_path
  source_code_hash = data.archive_file.fetcher_code.output_base64sha256

  # No VPC config, no function URL, no event sources.
}

# ---------------------------------------------------------------------------
# Resource policy — one permission per consumer principal
# ---------------------------------------------------------------------------

resource "aws_lambda_permission" "consumer_invoke" {
  for_each = toset(var.consumer_principal_arns)

  statement_id  = "AllowInvoke-${md5(each.value)}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fetcher.function_name
  principal     = each.value
}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

output "fetcher_function_arn" {
  description = "ARN of the fetcher Lambda function."
  value       = aws_lambda_function.fetcher.arn
}

output "fetcher_function_name" {
  description = "Name of the fetcher Lambda function."
  value       = aws_lambda_function.fetcher.function_name
}
