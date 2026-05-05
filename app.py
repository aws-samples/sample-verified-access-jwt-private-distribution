"""CDK app entry point for the AVA JWT Key Private Distribution sample.

This app instantiates two stacks:

* ``FetcherStack`` — deployed in the producer account, packages the AVA key
  fetcher Lambda and authorizes the listed consumer principals to invoke it.
* ``ConsumerStack`` — deployed in the consumer account, provisions the
  Lambda interface VPC endpoint, the endpoint policy, and the workload role
  scoped to the fetcher ARN.

Both stacks are driven by CDK context. Each stack is only instantiated when
the context values it needs are present, so operators can deploy the fetcher
first, capture its ARN, then deploy the consumer side with that ARN supplied
via ``-c fetcher_function_arn=...``.

Example invocations::

    # Deploy the fetcher only:
    cdk deploy FetcherStack \\
        -c consumer_principal_arns='["arn:aws:iam::111122223333:role/my-workload"]'

    # Later, deploy the consumer side wired to the fetcher:
    cdk deploy ConsumerStack \\
        -c fetcher_function_arn=arn:aws:lambda:us-east-1:444455556666:function:Fetcher \\
        -c vpc_id=vpc-0abc123 \\
        -c subnet_ids='["subnet-0aaa","subnet-0bbb"]'
"""

from __future__ import annotations

import json
import os

import aws_cdk as cdk
from cdk_nag import AwsSolutionsChecks

from infra.consumer_stack.stack import ConsumerStack
from infra.fetcher_stack.stack import FetcherStack


def _parse_json_context(value):
    """Parse a CDK context value that may be a JSON string or already a list.

    CDK ``-c key='["a","b"]'`` passes the value as a raw string.  This helper
    ensures we always get a Python list regardless of whether the CDK CLI
    pre-parsed it or not.
    """
    if isinstance(value, str):
        return json.loads(value)
    return value


def _env() -> cdk.Environment:
    """Resolve the CDK Environment from the standard CDK env variables.

    ``from_lookup`` (used by the consumer stack to resolve the existing VPC)
    requires a concrete account+region at synth time, so we wire the
    environment through ``CDK_DEFAULT_ACCOUNT`` / ``CDK_DEFAULT_REGION``.
    """
    return cdk.Environment(
        account=os.environ.get("CDK_DEFAULT_ACCOUNT"),
        region=os.environ.get("CDK_DEFAULT_REGION"),
    )


def main() -> None:
    app = cdk.App()

    # --- cdk-nag: AWS Solutions checks on all stacks ------------------------
    cdk.Aspects.of(app).add(AwsSolutionsChecks(verbose=True))

    # --- FetcherStack (producer side) ---------------------------------------
    # Instantiated when consumer_principal_arns context is provided.
    consumer_principal_arns_raw = app.node.try_get_context("consumer_principal_arns")
    if consumer_principal_arns_raw is not None:
        FetcherStack(
            app,
            "FetcherStack",
            consumer_principal_arns=_parse_json_context(consumer_principal_arns_raw),
            env=_env(),
        )

    # --- ConsumerStack (consumer side) --------------------------------------
    # Instantiated when all three required context values are provided.
    fetcher_function_arn = app.node.try_get_context("fetcher_function_arn")
    vpc_id = app.node.try_get_context("vpc_id")
    vpc_cidr = app.node.try_get_context("vpc_cidr")
    subnet_ids_raw = app.node.try_get_context("subnet_ids")
    if (
        fetcher_function_arn is not None
        and vpc_id is not None
        and vpc_cidr is not None
        and subnet_ids_raw is not None
    ):
        ConsumerStack(
            app,
            "ConsumerStack",
            fetcher_function_arn=fetcher_function_arn,
            vpc_id=vpc_id,
            vpc_cidr=vpc_cidr,
            subnet_ids=_parse_json_context(subnet_ids_raw),
            env=_env(),
        )

    app.synth()


if __name__ == "__main__":
    main()
