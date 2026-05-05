"""P6 (producer portion) — Fetcher resource policy and execution role are least-privilege.

This module asserts that the synthesized FetcherStack CloudFormation template
enforces least-privilege constraints on the fetcher Lambda:

- Resource policy: exactly one ``AWS::Lambda::Permission`` per consumer
  principal, each scoped to ``lambda:InvokeFunction``.
- Execution role: only ``AWSLambdaBasicExecutionRole`` managed policy, no
  inline policies.
- No function URL, no event source mapping, no VPC config, no API Gateway,
  no ALB.
- Runtime ``python3.14``, architecture ``arm64``.

**Validates: Requirements R2.4, R3.2, R4.1, R4.2, R4.3, R4.4, R4.5,
R12.1, R12.2, R12.3, R12.4, R13.1, R13.2**
"""

from __future__ import annotations

import aws_cdk as cdk
import pytest
from aws_cdk import assertions

from infra.fetcher_stack.stack import FetcherStack

# ---------------------------------------------------------------------------
# Dummy consumer principal ARNs used across positive tests
# ---------------------------------------------------------------------------
CONSUMER_ARN_1 = "arn:aws:iam::111122223333:role/consumer-workload-role-1"
CONSUMER_ARN_2 = "arn:aws:iam::444455556666:role/consumer-workload-role-2"


def _synth_template(
    consumer_principal_arns: list[str] | None = None,
) -> assertions.Template:
    """Synthesize a FetcherStack and return the CDK assertions Template."""
    if consumer_principal_arns is None:
        consumer_principal_arns = [CONSUMER_ARN_1, CONSUMER_ARN_2]
    app = cdk.App()
    stack = FetcherStack(
        app,
        "TestFetcherStack",
        consumer_principal_arns=consumer_principal_arns,
    )
    return assertions.Template.from_stack(stack)


# ===================================================================
# Positive tests — two consumer principals
# ===================================================================


class TestLambdaPermissions:
    """Exactly two AWS::Lambda::Permission resources, each scoped correctly."""

    def test_exactly_two_permissions(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::Lambda::Permission", 2)

    def test_each_permission_action_is_invoke(self) -> None:
        template = _synth_template()
        permissions = template.find_resources("AWS::Lambda::Permission")
        for logical_id, resource in permissions.items():
            props = resource["Properties"]
            assert props["Action"] == "lambda:InvokeFunction", (
                f"{logical_id} has unexpected Action: {props['Action']}"
            )

    def test_permissions_cover_both_principals(self) -> None:
        template = _synth_template()
        permissions = template.find_resources("AWS::Lambda::Permission")
        principals = {
            resource["Properties"]["Principal"]
            for resource in permissions.values()
        }
        assert principals == {CONSUMER_ARN_1, CONSUMER_ARN_2}


class TestLambdaFunction:
    """The AWS::Lambda::Function resource matches expected configuration."""

    def test_runtime_is_python314(self) -> None:
        template = _synth_template()
        template.has_resource_properties(
            "AWS::Lambda::Function",
            {"Runtime": "python3.14"},
        )

    def test_architecture_is_arm64(self) -> None:
        template = _synth_template()
        template.has_resource_properties(
            "AWS::Lambda::Function",
            {"Architectures": ["arm64"]},
        )

    def test_no_vpc_config(self) -> None:
        template = _synth_template()
        functions = template.find_resources("AWS::Lambda::Function")
        for logical_id, resource in functions.items():
            props = resource.get("Properties", {})
            assert "VpcConfig" not in props, (
                f"{logical_id} unexpectedly has VpcConfig"
            )


class TestExecutionRole:
    """Execution role carries only AWSLambdaBasicExecutionRole, no inline policies."""

    def test_managed_policy_is_basic_execution_only(self) -> None:
        template = _synth_template()
        roles = template.find_resources("AWS::IAM::Role")
        # There should be exactly one role (the function's execution role).
        assert len(roles) == 1, f"Expected 1 IAM role, found {len(roles)}"
        role = next(iter(roles.values()))
        managed_arns = role["Properties"].get("ManagedPolicyArns", [])
        # CDK emits the managed policy ARN as a Fn::Join referencing the
        # partition. Resolve it by checking the suffix.
        for arn_expr in managed_arns:
            if isinstance(arn_expr, dict) and "Fn::Join" in arn_expr:
                joined = "".join(
                    part if isinstance(part, str) else "<ref>"
                    for part in arn_expr["Fn::Join"][1]
                )
                assert "AWSLambdaBasicExecutionRole" in joined
            elif isinstance(arn_expr, str):
                assert "AWSLambdaBasicExecutionRole" in arn_expr

    def test_no_inline_policies_on_role(self) -> None:
        template = _synth_template()
        # AWS::IAM::Policy resources represent inline policies CDK attaches
        # to the role. There should be none.
        template.resource_count_is("AWS::IAM::Policy", 0)


class TestNoUnwantedResources:
    """No function URL, event source mapping, API Gateway, or ALB resources."""

    def test_no_event_source_mapping(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::Lambda::EventSourceMapping", 0)

    def test_no_lambda_url(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::Lambda::Url", 0)

    def test_no_api_gateway_rest_api(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::ApiGateway::RestApi", 0)

    def test_no_api_gateway_http_api(self) -> None:
        template = _synth_template()
        template.resource_count_is("AWS::ApiGatewayV2::Api", 0)

    def test_no_alb(self) -> None:
        template = _synth_template()
        template.resource_count_is(
            "AWS::ElasticLoadBalancingV2::LoadBalancer", 0
        )

    def test_no_alb_target_group(self) -> None:
        template = _synth_template()
        template.resource_count_is(
            "AWS::ElasticLoadBalancingV2::TargetGroup", 0
        )

    def test_no_alb_listener(self) -> None:
        template = _synth_template()
        template.resource_count_is(
            "AWS::ElasticLoadBalancingV2::Listener", 0
        )


# ===================================================================
# Negative tests — synth-time validation
# ===================================================================


class TestSynthValidation:
    """FetcherStack rejects invalid consumer_principal_arns at synth time."""

    def test_empty_consumer_arns_raises(self) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            _synth_template(consumer_principal_arns=[])

    def test_invalid_arn_syntax_raises(self) -> None:
        with pytest.raises(ValueError, match="Invalid consumer principal ARN"):
            _synth_template(
                consumer_principal_arns=["not-a-valid-arn"]
            )

    def test_govcloud_arn_rejected(self) -> None:
        """GovCloud partition ARNs are not valid for the commercial-only stack."""
        with pytest.raises(ValueError, match="Invalid consumer principal ARN"):
            _synth_template(
                consumer_principal_arns=[
                    "arn:aws-us-gov:iam::111122223333:role/some-role"
                ]
            )
