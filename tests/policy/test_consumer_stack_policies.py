"""P6 (consumer portion) — VPCE is scoped to exactly the Fetcher ARN.

This module asserts that the synthesized ConsumerStack CloudFormation template
enforces least-privilege constraints on the consumer side:

- VPC Endpoint: ``AWS::EC2::VPCEndpoint`` of type ``Interface`` for the Lambda
  service, with a ``PolicyDocument`` whose only statement allows
  ``lambda:InvokeFunction`` on the fetcher ARN and no other action or resource.
- No Internet Gateway, NAT Gateway, or VPC Gateway Attachment (IGW type).
- Security group ingress restricted to TCP 443 from the supplied VPC CIDR only.
- No IAM roles created (workload role is the adopter's responsibility).
- ``CfnOutput`` for ``LambdaVpcEndpointId``.

**Validates: Requirements R1.1, R1.2, R1.3, R1.5, R3.3, R3.6**
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import assertions

from infra.consumer_stack.stack import ConsumerStack

# ---------------------------------------------------------------------------
# Dummy values used across all tests
# ---------------------------------------------------------------------------
FETCHER_FUNCTION_ARN = (
    "arn:aws:lambda:us-east-1:444455556666:function:Fetcher"
)
VPC_ID = "vpc-0abc123"
VPC_CIDR = "10.0.0.0/16"
SUBNET_IDS = ["subnet-0aaa", "subnet-0bbb"]


def _synth_template() -> assertions.Template:
    """Synthesize a ConsumerStack and return the CDK assertions Template."""
    app = cdk.App()
    stack = ConsumerStack(
        app,
        "TestConsumerStack",
        fetcher_function_arn=FETCHER_FUNCTION_ARN,
        vpc_id=VPC_ID,
        vpc_cidr=VPC_CIDR,
        subnet_ids=SUBNET_IDS,
    )
    return assertions.Template.from_stack(stack)


def _synth_raw() -> dict:
    """Synthesize a ConsumerStack and return the raw CloudFormation dict."""
    template = _synth_template()
    return template.to_json()


# ===================================================================
# VPC Endpoint tests
# ===================================================================


class TestVpcEndpoint:
    """The Lambda Interface VPC Endpoint is present and correctly scoped."""

    def test_vpce_exists_with_interface_type(self) -> None:
        template = _synth_template()
        template.has_resource_properties(
            "AWS::EC2::VPCEndpoint",
            {"VpcEndpointType": "Interface"},
        )

    def test_vpce_policy_allows_only_invoke_on_fetcher_arn(self) -> None:
        raw = _synth_raw()
        resources = raw["Resources"]
        vpce_resources = {
            lid: res
            for lid, res in resources.items()
            if res["Type"] == "AWS::EC2::VPCEndpoint"
        }
        assert len(vpce_resources) >= 1, "Expected at least one VPCEndpoint"

        for logical_id, resource in vpce_resources.items():
            props = resource["Properties"]
            policy_doc = props.get("PolicyDocument")
            assert policy_doc is not None, (
                f"{logical_id} missing PolicyDocument"
            )

            statements = policy_doc.get("Statement", [])
            assert len(statements) == 1, (
                f"{logical_id} expected 1 policy statement, got {len(statements)}"
            )

            stmt = statements[0]
            assert stmt["Effect"] == "Allow"

            action = stmt["Action"]
            if isinstance(action, list):
                assert action == ["lambda:InvokeFunction"]
            else:
                assert action == "lambda:InvokeFunction"

            resource_val = stmt["Resource"]
            if isinstance(resource_val, list):
                assert resource_val == [FETCHER_FUNCTION_ARN]
            else:
                assert resource_val == FETCHER_FUNCTION_ARN


# ===================================================================
# No internet egress resources
# ===================================================================


class TestNoInternetEgress:
    """ConsumerStack must not create IGW, NAT, or IGW-type gateway attachments."""

    def test_no_internet_gateway(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::EC2::InternetGateway", 0)

    def test_no_nat_gateway(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::EC2::NatGateway", 0)

    def test_no_vpc_gateway_attachment(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::EC2::VPCGatewayAttachment", 0)


# ===================================================================
# No IAM roles (adopter's responsibility)
# ===================================================================


class TestNoIamRoles:
    """ConsumerStack must not create IAM roles or inline policies."""

    def test_no_iam_roles(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::IAM::Role", 0)

    def test_no_iam_policies(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::IAM::Policy", 0)


# ===================================================================
# Security group tests
# ===================================================================


class TestSecurityGroup:
    """Security group allows inbound TCP 443 from the VPC CIDR only."""

    def test_security_group_ingress_tcp_443(self) -> None:
        raw = _synth_raw()
        resources = raw["Resources"]

        sg_resources = {
            lid: res
            for lid, res in resources.items()
            if res["Type"] == "AWS::EC2::SecurityGroup"
        }
        assert len(sg_resources) >= 1, "Expected at least one SecurityGroup"

        found_443 = False
        for _logical_id, resource in sg_resources.items():
            props = resource["Properties"]
            ingress_rules = props.get("SecurityGroupIngress", [])
            for rule in ingress_rules:
                if (
                    rule.get("IpProtocol") == "tcp"
                    and rule.get("FromPort") == 443
                    and rule.get("ToPort") == 443
                ):
                    found_443 = True

        assert found_443, "No security group ingress rule found for TCP 443"

    def test_ingress_uses_vpc_cidr(self) -> None:
        """The ingress rule uses the supplied VPC CIDR, not a hardcoded range."""
        raw = _synth_raw()
        resources = raw["Resources"]

        sg_resources = {
            lid: res
            for lid, res in resources.items()
            if res["Type"] == "AWS::EC2::SecurityGroup"
        }

        found_cidr = False
        for _logical_id, resource in sg_resources.items():
            props = resource["Properties"]
            ingress_rules = props.get("SecurityGroupIngress", [])
            for rule in ingress_rules:
                if rule.get("CidrIp") == VPC_CIDR:
                    found_cidr = True

        assert found_cidr, (
            f"No ingress rule found with CidrIp={VPC_CIDR}"
        )

    def test_no_ingress_rule_outside_443(self) -> None:
        raw = _synth_raw()
        resources = raw["Resources"]

        sg_resources = {
            lid: res
            for lid, res in resources.items()
            if res["Type"] == "AWS::EC2::SecurityGroup"
        }

        for logical_id, resource in sg_resources.items():
            props = resource["Properties"]
            ingress_rules = props.get("SecurityGroupIngress", [])
            for rule in ingress_rules:
                from_port = rule.get("FromPort")
                to_port = rule.get("ToPort")
                if from_port is not None and to_port is not None:
                    assert from_port == 443 and to_port == 443, (
                        f"{logical_id} has ingress rule on ports "
                        f"{from_port}-{to_port}, expected 443 only"
                    )


# ===================================================================
# CfnOutput tests
# ===================================================================


class TestOutputs:
    """ConsumerStack emits the required CfnOutputs."""

    def test_lambda_vpc_endpoint_id_output(self) -> None:
        template = _synth_template()
        outputs = template.to_json().get("Outputs", {})
        matching = [
            k for k in outputs if "LambdaVpcEndpointId" in k
        ]
        assert len(matching) >= 1, (
            "Expected a CfnOutput containing 'LambdaVpcEndpointId'"
        )

    def test_no_workload_role_arn_output(self) -> None:
        """ConsumerStack should not emit a workload role ARN output."""
        template = _synth_template()
        outputs = template.to_json().get("Outputs", {})
        matching = [
            k for k in outputs if "ConsumerWorkloadRoleArn" in k
        ]
        assert len(matching) == 0, (
            "ConsumerStack should not create a workload role output"
        )
