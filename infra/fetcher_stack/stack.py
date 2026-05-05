"""FetcherStack — deploys the AVA JWT key fetcher Lambda.

This stack provisions:
- A Lambda function (python3.14, arm64, stdlib-only, no VPC) that fetches
  AVA signing public keys by ``kid`` from the internet-facing AVA endpoint.
- One ``AWS::Lambda::Permission`` per consumer principal ARN, scoped to
  ``lambda:InvokeFunction``.
- A ``CfnOutput`` named ``FetcherFunctionArn`` exporting the function ARN.

Requirements: R2.1, R2.3, R2.4, R2.5, R2.6, R4.1, R4.2, R4.3, R4.4, R4.5,
              R12.1, R12.2, R12.3, R12.4, R13.1, R13.2, R13.3, R13.4
"""

from __future__ import annotations

import re

import aws_cdk as cdk
from aws_cdk import aws_lambda as lambda_
from cdk_nag import NagSuppressions
from constructs import Construct

# Regex for syntactically valid IAM role/user ARNs (commercial partition).
_IAM_PRINCIPAL_ARN_RE = re.compile(
    r"^arn:aws:iam::\d{12}:(role|user)/.+$"
)


class FetcherStack(cdk.Stack):
    """CDK stack for the AVA JWT key fetcher Lambda (producer side).

    Parameters
    ----------
    consumer_principal_arns:
        IAM principal ARNs (roles or users) permitted to invoke the fetcher.
        Must be non-empty; each ARN must match the IAM principal ARN pattern.
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        consumer_principal_arns: list[str],
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # --- Synth-time validation (R12.3, R12.4) ---------------------------
        if not consumer_principal_arns:
            raise ValueError(
                "consumer_principal_arns must not be empty. "
                "At least one consumer principal ARN is required."
            )

        for arn in consumer_principal_arns:
            if not _IAM_PRINCIPAL_ARN_RE.match(arn):
                raise ValueError(
                    f"Invalid consumer principal ARN: {arn!r}. "
                    "Must match ^arn:aws:iam::\\d{{12}}:(role|user)/.+$"
                )

        # --- Lambda function (R2.1, R4.4, R13.1, R13.2, R13.3, R13.4) ------
        fetcher_fn = lambda_.Function(
            self,
            "FetcherFunction",
            runtime=lambda_.Runtime.PYTHON_3_14,
            architecture=lambda_.Architecture.ARM_64,
            handler="handler.handler",
            code=lambda_.Code.from_asset("src/fetcher/"),
            timeout=cdk.Duration.seconds(10),
            memory_size=256,
            # Execution role: only AWSLambdaBasicExecutionRole (R4.5).
            # CDK auto-creates a role with this managed policy by default.
            # No VPC config (R4.4), no function URL (R4.1), no event sources (R4.3).
        )

        # Verify the auto-created role has only the basic execution policy.
        # CDK attaches AWSLambdaBasicExecutionRole by default when no VPC is
        # configured, which is exactly what we want. No additional policies.

        # --- cdk-nag suppressions --------------------------------------------
        NagSuppressions.add_resource_suppressions(
            fetcher_fn,
            [
                {
                    "id": "AwsSolutions-IAM4",
                    "reason": (
                        "AWSLambdaBasicExecutionRole is the intentional minimal "
                        "policy for this function (R4.5). The fetcher has no AWS "
                        "API dependencies — it only needs CloudWatch Logs."
                    ),
                    "appliesTo": [
                        "Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
                    ],
                },
            ],
            apply_to_children=True,
        )

        # --- Resource policy: one CfnPermission per consumer ARN (R2.4, R12.2) ---
        for idx, principal_arn in enumerate(consumer_principal_arns):
            lambda_.CfnPermission(
                self,
                f"InvokePermission{idx}",
                action="lambda:InvokeFunction",
                function_name=fetcher_fn.function_name,
                principal=principal_arn,
            )

        # --- Output (R2.5) ---------------------------------------------------
        cdk.CfnOutput(
            self,
            "FetcherFunctionArn",
            value=fetcher_fn.function_arn,
        )
