# Terraform Modules — AVA JWT Key Private Distribution

Terraform equivalent of the CDK stacks in `infra/`. Both implementations
share the same handler code in `src/fetcher/`.

## Modules

### `modules/fetcher` (producer side)

Deploys the fetcher Lambda function and grants `lambda:InvokeFunction` to
the specified consumer principal ARNs.

| Variable | Required | Description |
|----------|----------|-------------|
| `consumer_principal_arns` | yes | IAM principal ARNs permitted to invoke the fetcher |
| `handler_source_dir` | no | Path to `src/fetcher/` (default: `../../../src/fetcher`) |
| `function_name` | no | Lambda function name (default: `ava-jwt-key-fetcher`) |

| Output | Description |
|--------|-------------|
| `fetcher_function_arn` | ARN of the fetcher Lambda |
| `fetcher_function_name` | Name of the fetcher Lambda |

### `modules/consumer` (consumer side)

Deploys the Lambda Interface VPC Endpoint with an endpoint policy scoped to
the fetcher ARN, plus a security group allowing HTTPS (443) from the VPC CIDR.

Does **not** create a VPC, IGW, NAT, or IAM roles. Your workload's existing
execution role must include `lambda:InvokeFunction` on the fetcher ARN.

| Variable | Required | Description |
|----------|----------|-------------|
| `fetcher_function_arn` | yes | ARN of the fetcher Lambda from the fetcher module |
| `vpc_id` | yes | ID of the existing air-gapped VPC |
| `vpc_cidr` | yes | CIDR block of the VPC (scopes the security group ingress) |
| `subnet_ids` | yes | Subnet IDs for the VPCE ENIs |

| Output | Description |
|--------|-------------|
| `vpc_endpoint_id` | ID of the Lambda Interface VPC Endpoint |
| `security_group_id` | ID of the VPCE security group |

## Deployment

```bash
# Producer account — deploy the fetcher
cd terraform/examples/complete
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your values

terraform init
terraform plan
terraform apply
```

For cross-account deployments, use separate Terraform configurations with
different AWS provider profiles for the fetcher and consumer modules.

## IAM Policy for Workloads

The consumer module does not create an IAM role. Add this policy statement
to your workload's existing execution role:

```json
{
  "Effect": "Allow",
  "Action": "lambda:InvokeFunction",
  "Resource": "<FETCHER_FUNCTION_ARN>"
}
```
