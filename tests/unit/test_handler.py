"""Unit tests for :func:`src.fetcher.handler.handler` — the Lambda entry point.

These tests exercise the handler's exception-catching and error-mapping logic
end-to-end. Each test mocks a specific failure point in the pipeline and
asserts the handler returns the correct structured error dict without raising.

The individual functions (``validate_payload``, ``parse_region_from_arn``,
``build_url``, ``fetch_pem``, ``validate_pem``) have their own dedicated test
suites. These tests focus on the *handler's catch clauses* — the code that
translates each exception type into a ``{"error": ..., "message": ...}``
response.

No test performs real network I/O.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from src.fetcher.handler import (
    ErrorCode,
    UpstreamError,
    UpstreamNotFoundError,
    UpstreamTimeoutError,
    handler,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_VALID_KID = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
_VALID_EVENT = {"kid": _VALID_KID}
_VALID_ARN = "arn:aws:lambda:us-east-1:123456789012:function:fetcher"
_VALID_CTX = SimpleNamespace(invoked_function_arn=_VALID_ARN)

_CANNED_PEM_BYTES: bytes = (
    ec.generate_private_key(ec.SECP384R1())
    .public_key()
    .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
)


# ---------------------------------------------------------------------------
# Success path
# ---------------------------------------------------------------------------


def test_handler_success_path() -> None:
    """Happy path: valid event + valid context → success response."""
    with patch("src.fetcher.handler.fetch_pem", return_value=_CANNED_PEM_BYTES):
        result = handler(_VALID_EVENT, _VALID_CTX)

    assert "pem" in result
    assert result["kid"] == _VALID_KID
    assert result["region"] == "us-east-1"
    assert "error" not in result


# ---------------------------------------------------------------------------
# InputValidationError branches
# ---------------------------------------------------------------------------


def test_handler_invalid_kid_missing() -> None:
    """Missing kid → INVALID_KID error."""
    result = handler({}, _VALID_CTX)
    assert result["error"] == ErrorCode.INVALID_KID.value
    assert "error" in result
    assert "pem" not in result


def test_handler_invalid_kid_wrong_shape() -> None:
    """Non-UUID kid → INVALID_KID error."""
    result = handler({"kid": "not-a-uuid"}, _VALID_CTX)
    assert result["error"] == ErrorCode.INVALID_KID.value


def test_handler_extra_fields() -> None:
    """Extra keys alongside kid → EXTRA_FIELDS error."""
    result = handler({"kid": _VALID_KID, "extra": "value"}, _VALID_CTX)
    assert result["error"] == ErrorCode.EXTRA_FIELDS.value


def test_handler_non_dict_payload() -> None:
    """Non-dict payload (e.g. a list) → INVALID_KID error."""
    result = handler(["not", "a", "dict"], _VALID_CTX)
    assert result["error"] == ErrorCode.INVALID_KID.value


def test_handler_non_string_kid() -> None:
    """Non-string kid value → INVALID_KID error."""
    result = handler({"kid": 12345}, _VALID_CTX)
    assert result["error"] == ErrorCode.INVALID_KID.value


# ---------------------------------------------------------------------------
# InvalidArnError branch
# ---------------------------------------------------------------------------


def test_handler_invalid_arn() -> None:
    """Malformed invoked_function_arn → UPSTREAM_ERROR / internal config error."""
    bad_ctx = SimpleNamespace(invoked_function_arn="not-an-arn")
    result = handler(_VALID_EVENT, bad_ctx)
    assert result["error"] == ErrorCode.UPSTREAM_ERROR.value
    assert result["message"] == "internal configuration error"


def test_handler_govcloud_arn_rejected() -> None:
    """GovCloud ARN → InvalidArnError → UPSTREAM_ERROR."""
    gov_ctx = SimpleNamespace(
        invoked_function_arn="arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:f"
    )
    result = handler(_VALID_EVENT, gov_ctx)
    assert result["error"] == ErrorCode.UPSTREAM_ERROR.value
    assert result["message"] == "internal configuration error"


# ---------------------------------------------------------------------------
# UpstreamNotFoundError branch
# ---------------------------------------------------------------------------


def test_handler_upstream_not_found() -> None:
    """fetch_pem raises UpstreamNotFoundError → UPSTREAM_NOT_FOUND."""
    with patch(
        "src.fetcher.handler.fetch_pem",
        side_effect=UpstreamNotFoundError(),
    ):
        result = handler(_VALID_EVENT, _VALID_CTX)

    assert result["error"] == ErrorCode.UPSTREAM_NOT_FOUND.value
    assert result["message"] == "key not found for kid"


# ---------------------------------------------------------------------------
# UpstreamTimeoutError branch
# ---------------------------------------------------------------------------


def test_handler_upstream_timeout() -> None:
    """fetch_pem raises UpstreamTimeoutError → UPSTREAM_TIMEOUT."""
    with patch(
        "src.fetcher.handler.fetch_pem",
        side_effect=UpstreamTimeoutError(),
    ):
        result = handler(_VALID_EVENT, _VALID_CTX)

    assert result["error"] == ErrorCode.UPSTREAM_TIMEOUT.value
    assert result["message"] == "upstream timeout"


# ---------------------------------------------------------------------------
# UpstreamError branch (non-404, non-timeout)
# ---------------------------------------------------------------------------


def test_handler_upstream_error_5xx() -> None:
    """fetch_pem raises UpstreamError(status=500) → UPSTREAM_ERROR."""
    with patch(
        "src.fetcher.handler.fetch_pem",
        side_effect=UpstreamError("upstream HTTP 500", status=500),
    ):
        result = handler(_VALID_EVENT, _VALID_CTX)

    assert result["error"] == ErrorCode.UPSTREAM_ERROR.value
    assert result["message"] == "upstream error"


# ---------------------------------------------------------------------------
# InvalidPemError branch
# ---------------------------------------------------------------------------


def test_handler_invalid_pem() -> None:
    """validate_pem raises InvalidPemError → INVALID_PEM."""
    with patch(
        "src.fetcher.handler.fetch_pem",
        return_value=b"not a pem at all",
    ):
        result = handler(_VALID_EVENT, _VALID_CTX)

    assert result["error"] == ErrorCode.INVALID_PEM.value
    assert result["message"] == "upstream response not PEM"


# ---------------------------------------------------------------------------
# InvalidKeyTypeError branch
# ---------------------------------------------------------------------------


def test_handler_invalid_key_type() -> None:
    """validate_pem raises InvalidKeyTypeError → INVALID_KEY_TYPE."""
    # Generate a SECP256R1 PEM — valid PEM but wrong curve
    wrong_curve_pem = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    with patch(
        "src.fetcher.handler.fetch_pem",
        return_value=wrong_curve_pem,
    ):
        result = handler(_VALID_EVENT, _VALID_CTX)

    assert result["error"] == ErrorCode.INVALID_KEY_TYPE.value
    assert result["message"] == "upstream key not ES384"


# ---------------------------------------------------------------------------
# Catch-all Exception branch
# ---------------------------------------------------------------------------


def test_handler_catch_all_exception() -> None:
    """An unexpected exception in the pipeline → UPSTREAM_ERROR / internal error."""
    with patch(
        "src.fetcher.handler.fetch_pem",
        side_effect=RuntimeError("something completely unexpected"),
    ):
        result = handler(_VALID_EVENT, _VALID_CTX)

    assert result["error"] == ErrorCode.UPSTREAM_ERROR.value
    assert result["message"] == "internal error"


# ---------------------------------------------------------------------------
# Error responses never echo caller input
# ---------------------------------------------------------------------------


def test_error_messages_never_contain_kid() -> None:
    """Error message fields must not echo the caller-supplied kid value."""
    adversarial_kid = "INJECTED-VALUE-f47ac10b"
    result = handler({"kid": adversarial_kid}, _VALID_CTX)
    assert result["error"] == ErrorCode.INVALID_KID.value
    assert adversarial_kid not in result["message"]


def test_error_messages_never_contain_extra_keys() -> None:
    """Error message fields must not echo caller-supplied extra key names."""
    result = handler({"kid": _VALID_KID, "secret_key": "leaked"}, _VALID_CTX)
    assert result["error"] == ErrorCode.EXTRA_FIELDS.value
    assert "secret_key" not in result["message"]
    assert "leaked" not in result["message"]


# ---------------------------------------------------------------------------
# Handler never raises
# ---------------------------------------------------------------------------


def test_handler_never_raises_on_none_context() -> None:
    """Even a None context (AttributeError) is caught by the catch-all."""
    result = handler(_VALID_EVENT, None)
    assert "error" in result
    assert "pem" not in result
