"""Unit tests for :func:`src.fetcher.handler.parse_region_from_arn`.

Validates: Requirements R6.1, R6.4, R15.2.

``parse_region_from_arn`` is the mechanism that binds the fetcher's upstream
region to its own Lambda function identity rather than to any caller input
(R6.1). It is therefore one of the load-bearing trust-boundary checks in the
handler: a permissive parser here would reopen threat T1 (caller-influenced
destination) by letting a malformed or wrong-partition ARN propagate into
URL construction.

The tests below exercise:

* **Positive cases** across several commercial regions, including regions
  with longer geo segments and multi-word groupings (``ap-southeast-3``).
* **Negative cases** covering every failure branch documented in the
  function's docstring and referenced by the design:

    - non-``aws`` partition (``aws-us-gov``, ``aws-cn``) — R15.2 narrows
      scope to the commercial partition only.
    - non-Lambda service (``s3``, ``iam``) — not a function ARN.
    - fewer than seven segments — truncated ARN.
    - more than seven segments — alias/version-qualified ARN or layer ARN.
    - region segment not matching ``REGION_REGEX`` — would leak into URL
      construction if accepted.
    - empty string — zero-length input.
    - non-string inputs — defensive type guard in the function.

Every negative case must raise :class:`InvalidArnError`. No test performs
network I/O.
"""

from __future__ import annotations

import pytest

from src.fetcher.handler import InvalidArnError, parse_region_from_arn

# ---------------------------------------------------------------------------
# Positive cases
# ---------------------------------------------------------------------------
#
# Each entry is (region, arn). We construct canonical 7-part Lambda function
# ARNs with a dummy 12-digit account ID and function name. The parser must
# extract exactly the region segment we supplied — no normalization, no
# lowercasing, no trimming (regions are already lowercase per REGION_REGEX).

_POSITIVE_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-2",
    "eu-central-1",
    "eu-north-1",
    "ap-northeast-1",
    "ap-southeast-3",
    "sa-east-1",
    "ca-central-1",
    "af-south-1",
    "me-south-1",
]


@pytest.mark.parametrize("region", _POSITIVE_REGIONS)
def test_extracts_region_from_well_formed_lambda_arn(region: str) -> None:
    """A canonical 7-part ``arn:aws:lambda:...`` ARN yields its region segment."""
    arn = f"arn:aws:lambda:{region}:123456789012:function:MyFn"
    assert parse_region_from_arn(arn) == region


# ---------------------------------------------------------------------------
# Negative cases — wrong partition (R15.2)
# ---------------------------------------------------------------------------
#
# GovCloud and China partitions use ``aws-us-gov`` and ``aws-cn`` respectively
# as the second segment. The design intentionally narrows scope to the
# commercial partition, so the parser rejects these outright. Even though
# the ARN is otherwise shaped correctly and carries a valid-looking region,
# the partition check fires before the region check.


@pytest.mark.parametrize(
    "arn",
    [
        # GovCloud: aws-us-gov partition.
        "arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:MyFn",
        "arn:aws-us-gov:lambda:us-gov-east-1:123456789012:function:MyFn",
        # China: aws-cn partition.
        "arn:aws-cn:lambda:cn-north-1:123456789012:function:MyFn",
        "arn:aws-cn:lambda:cn-northwest-1:123456789012:function:MyFn",
    ],
)
def test_rejects_non_commercial_partition(arn: str) -> None:
    """Non-``aws`` partitions must be rejected per R15.2."""
    with pytest.raises(InvalidArnError):
        parse_region_from_arn(arn)


# ---------------------------------------------------------------------------
# Negative cases — wrong service
# ---------------------------------------------------------------------------
#
# The parser is specifically for Lambda function ARNs. Any other service
# (S3, IAM, EC2, etc.) must be rejected, even if the overall 7-part shape
# happens to be satisfied.


@pytest.mark.parametrize(
    "arn",
    [
        # S3 bucket object ARN — wrong service, though 7 parts happens to split oddly.
        # (S3 ARNs are typically 6 parts; we also include a synthetic 7-part one.)
        "arn:aws:s3:us-east-1:123456789012:bucket:foo",
        # IAM role ARN — 6 parts, so this also exercises the "wrong count" guard.
        "arn:aws:iam::123456789012:role/bar",
        # Another 7-part non-lambda ARN: a synthetic DynamoDB-like shape.
        "arn:aws:dynamodb:us-east-1:123456789012:table:MyTable",
        # EC2 instance ARN.
        "arn:aws:ec2:us-east-1:123456789012:instance:i-abc",
        # SNS topic ARN — 6 parts, wrong service.
        "arn:aws:sns:us-east-1:123456789012:MyTopic",
    ],
)
def test_rejects_non_lambda_service(arn: str) -> None:
    """Non-Lambda service ARNs must be rejected."""
    with pytest.raises(InvalidArnError):
        parse_region_from_arn(arn)


# ---------------------------------------------------------------------------
# Negative cases — wrong segment count
# ---------------------------------------------------------------------------
#
# Exactly seven colon-delimited parts are required. Both truncated ARNs
# (too few parts) and alias/version-qualified or layer ARNs (too many parts)
# must be rejected.


@pytest.mark.parametrize(
    "arn",
    [
        # Fewer than 7 parts.
        "arn:aws:lambda:us-east-1",  # 4 parts
        "arn:aws:lambda:us-east-1:123456789012",  # 5 parts
        "arn:aws:lambda:us-east-1:123456789012:function",  # 6 parts (no name)
        "arn",  # 1 part
        "arn:aws",  # 2 parts
        "arn:aws:lambda",  # 3 parts
    ],
)
def test_rejects_too_few_segments(arn: str) -> None:
    """ARNs with fewer than 7 colon-delimited parts must be rejected."""
    with pytest.raises(InvalidArnError):
        parse_region_from_arn(arn)


@pytest.mark.parametrize(
    "arn",
    [
        # Alias-qualified ARN — 8 parts (``:$LATEST`` or ``:prod``).
        "arn:aws:lambda:us-east-1:123456789012:function:MyFn:$LATEST",
        "arn:aws:lambda:us-east-1:123456789012:function:MyFn:prod",
        # Version-qualified ARN — 8 parts.
        "arn:aws:lambda:us-east-1:123456789012:function:MyFn:42",
        # Layer version ARN — 8 parts with ``layer`` resource type.
        "arn:aws:lambda:us-east-1:123456789012:layer:MyLayer:1",
        # Extra trailing segment garbage.
        "arn:aws:lambda:us-east-1:123456789012:function:MyFn:extra:more",
    ],
)
def test_rejects_too_many_segments(arn: str) -> None:
    """ARNs with more than 7 colon-delimited parts must be rejected."""
    with pytest.raises(InvalidArnError):
        parse_region_from_arn(arn)


# ---------------------------------------------------------------------------
# Negative cases — region segment not matching REGION_REGEX
# ---------------------------------------------------------------------------
#
# The region segment is what ends up in the upstream URL hostname. Any
# value not matching ``REGION_REGEX`` must fail here rather than propagate
# into URL construction where it would produce a malformed or
# attacker-controllable hostname.


@pytest.mark.parametrize(
    "arn",
    [
        # Uppercase region.
        "arn:aws:lambda:US-EAST-1:123456789012:function:MyFn",
        # Missing numeric suffix.
        "arn:aws:lambda:us-east:123456789012:function:MyFn",
        # Region with only one segment.
        "arn:aws:lambda:us:123456789012:function:MyFn",
        # Region with underscore rather than hyphen.
        "arn:aws:lambda:us_east_1:123456789012:function:MyFn",
        # Fully bogus region.
        "arn:aws:lambda:NOT-A-REGION:123456789012:function:MyFn",
        # Empty region segment.
        "arn:aws:lambda::123456789012:function:MyFn",
        # Region with trailing whitespace.
        "arn:aws:lambda:us-east-1 :123456789012:function:MyFn",
        # Region with leading whitespace.
        "arn:aws:lambda: us-east-1:123456789012:function:MyFn",
        # Digits where letters belong.
        "arn:aws:lambda:12-east-1:123456789012:function:MyFn",
        # Too many numeric-suffix digits is still fine per regex, but
        # letters in the suffix are not — this exercises the ``\d+`` tail.
        "arn:aws:lambda:us-east-a:123456789012:function:MyFn",
    ],
)
def test_rejects_region_not_matching_pattern(arn: str) -> None:
    """Region segments that don't match ``REGION_REGEX`` must be rejected."""
    with pytest.raises(InvalidArnError):
        parse_region_from_arn(arn)


# ---------------------------------------------------------------------------
# Negative cases — empty string
# ---------------------------------------------------------------------------


def test_rejects_empty_string() -> None:
    """The empty string must be rejected (splits to a single empty part)."""
    with pytest.raises(InvalidArnError):
        parse_region_from_arn("")


# ---------------------------------------------------------------------------
# Negative cases — non-string inputs (defensive type guard)
# ---------------------------------------------------------------------------
#
# The Lambda runtime always supplies a string for ``invoked_function_arn``,
# but the function's defensive ``isinstance`` guard (handler.py) must
# convert an unexpected non-string into ``InvalidArnError`` rather than
# letting a ``TypeError`` from ``.split()`` surface. Testing this pins the
# guard in place so a future refactor cannot silently drop it.


@pytest.mark.parametrize(
    "not_a_string",
    [
        None,
        123,
        123.45,
        True,
        False,
        b"arn:aws:lambda:us-east-1:123456789012:function:MyFn",
        ["arn", "aws", "lambda", "us-east-1", "123456789012", "function", "MyFn"],
        {"arn": "aws:lambda:us-east-1:123456789012:function:MyFn"},
        (),
    ],
)
def test_rejects_non_string_input(not_a_string: object) -> None:
    """Non-string inputs must raise ``InvalidArnError``, not ``TypeError``."""
    with pytest.raises(InvalidArnError):
        parse_region_from_arn(not_a_string)  # type: ignore[arg-type]
