"""ConsumerStack — consumer-side resources for air-gapped AVA JWT validation.

This stack provisions:
- An Interface VPC Endpoint for ``com.amazonaws.<region>.lambda`` in the
  supplied subnets, with an endpoint policy scoped to the fetcher ARN.
- A security group allowing inbound HTTPS (TCP 443) to the VPCE ENIs,
  scoped to the caller-supplied VPC CIDR.

The stack does NOT create a VPC, IGW, NAT, or IAM roles. It looks up an
existing VPC via ``from_vpc_attributes`` and places the endpoint in the
caller-supplied subnets.

**IAM role**: This stack does not create a workload IAM role. Your
application's existing execution role must include a policy statement
allowing ``lambda:InvokeFunction`` on the fetcher ARN. See the README
for the required policy statement.

Requirements: R1.1, R1.2, R1.3, R1.4, R1.5, R2.2, R3.3, R3.6
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import (
    aws_ec2 as ec2,
)
from aws_cdk import (
    aws_iam as iam,
)
from constructs import Construct


class ConsumerStack(cdk.Stack):
    """CDK stack for the consumer side of the AVA JWT key distribution bridge.

    Parameters
    ----------
    fetcher_function_arn:
        Full ARN of the fetcher Lambda function deployed by the
        ``FetcherStack`` in the producer account.
    vpc_id:
        ID of the existing air-gapped VPC (e.g. ``vpc-0abc123``).
    vpc_cidr:
        CIDR block of the existing VPC (e.g. ``10.0.0.0/16``). Used to
        scope the security group ingress rule for the VPCE ENIs.
    subnet_ids:
        List of subnet IDs within the VPC where the Lambda interface VPC
        endpoint ENIs will be placed.
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        fetcher_function_arn: str,
        vpc_id: str,
        vpc_cidr: str,
        subnet_ids: list[str],
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # --- Look up the existing VPC (R1.4) ---------------------------------
        vpc = ec2.Vpc.from_vpc_attributes(
            self,
            "ImportedVpc",
            vpc_id=vpc_id,
            availability_zones=cdk.Fn.get_azs(),
        )

        subnets = [
            ec2.Subnet.from_subnet_id(self, f"Subnet{idx}", subnet_id)
            for idx, subnet_id in enumerate(subnet_ids)
        ]

        # --- Security group for the VPCE ENIs (R1.1) -------------------------
        vpce_sg = ec2.SecurityGroup(
            self,
            "VpceSecurityGroup",
            vpc=vpc,
            description="Allow HTTPS to Lambda VPCE ENIs from VPC workloads",
            allow_all_outbound=False,
        )
        vpce_sg.add_ingress_rule(
            peer=ec2.Peer.ipv4(vpc_cidr),
            connection=ec2.Port.tcp(443),
            description="HTTPS from VPC CIDR to VPCE ENIs",
        )

        # --- VPC Endpoint for Lambda (R1.1, R3.3, R3.6) ----------------------
        endpoint_policy = iam.PolicyStatement(
            sid="AllowFetcherInvokeOnly",
            effect=iam.Effect.ALLOW,
            principals=[iam.AnyPrincipal()],
            actions=["lambda:InvokeFunction"],
            resources=[fetcher_function_arn],
        )

        vpce = ec2.InterfaceVpcEndpoint(
            self,
            "LambdaVpcEndpoint",
            vpc=vpc,
            service=ec2.InterfaceVpcEndpointAwsService.LAMBDA_,
            subnets=ec2.SubnetSelection(subnets=subnets),
            security_groups=[vpce_sg],
            private_dns_enabled=True,
            open=False,
        )
        vpce.add_to_policy(endpoint_policy)

        # --- Outputs (R1.5) ---------------------------------------------------
        cdk.CfnOutput(
            self,
            "LambdaVpcEndpointId",
            value=vpce.vpc_endpoint_id,
        )
