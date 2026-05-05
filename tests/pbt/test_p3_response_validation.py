"""P3 — Response validation: output is an ES384 public key in PEM form, else error.

This module is the property-based test suite for the third of the handler's
trust-critical correctness properties:

    **P3 — Response validation: output is an ES384 public key in PEM form,
    else error.**

Validates: Requirements R8.1, R8.5, R8.6, R8.7.

Where P1 and P2 prove that the *input* fence and *URL construction* are
correct, P3 proves that the *output* gate (trust boundary 3) holds: the
``validate_pem`` function accepts only well-formed PEM-encoded
``SubjectPublicKeyInfo`` structures whose algorithm and curve OIDs identify
an ES384 (SECP384R1) public key, and rejects everything else by raising
either ``InvalidPemError`` or ``InvalidKeyTypeError``.

The property is tested from five complementary angles:

1. **Negative — unconstrained bytes.** Arbitrary ``binary()`` data must
   never pass validation. The probability that random bytes happen to form
   a valid PEM envelope wrapping a valid DER SPKI with the correct OIDs is
   astronomically low, but the property must hold universally.

2. **Positive — on-the-fly SECP384R1 PEMs.** Keys generated via
   ``cryptography.hazmat`` (dev-only dependency) must round-trip through
   ``validate_pem`` and return the PEM string unchanged.

3. **Targeted negative — wrong EC curves.** PEM-encoded EC public keys on
   SECP256R1 and SECP521R1 must be rejected with ``InvalidKeyTypeError``.

4. **Targeted negative — RSA keys.** PEM-encoded RSA public keys must be
   rejected (either ``InvalidKeyTypeError`` or ``InvalidPemError``
   depending on how the DER walker handles RSA's ``NULL`` parameter).

5. **Targeted negative — corrupted base64 payloads.** Valid PEM envelopes
   whose base64 body has been corrupted must raise ``InvalidPemError``.

No network I/O occurs in these tests; ``validate_pem`` is pure.
"""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from hypothesis import given, settings
from hypothesis import strategies as st

from src.fetcher.handler import InvalidKeyTypeError, InvalidPemError, validate_pem

# ---------------------------------------------------------------------------
# Helpers — key generation via cryptography (dev-only dependency)
# ---------------------------------------------------------------------------


def _generate_ec_pem(curve: ec.EllipticCurve) -> bytes:
    """Generate an EC public key PEM on the given curve."""
    private_key = ec.generate_private_key(curve)
    return private_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )


def _generate_rsa_pem() -> bytes:
    """Generate an RSA public key PEM (2048-bit)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )


def _corrupt_pem_base64(pem_bytes: bytes) -> bytes:
    """Take a valid PEM and corrupt its base64 payload.

    Replaces the base64 body with bytes that are valid base64 characters
    but decode to garbage DER, preserving the PEM envelope so the failure
    occurs at the DER parsing stage rather than the envelope regex.
    """
    pem_str = pem_bytes.decode("utf-8")
    lines = pem_str.splitlines()
    # lines[0] = header, lines[-1] = footer, middle = base64
    # Replace the base64 body with a short, valid base64 string that
    # decodes to garbage DER.
    garbage_der = b"\x30\x03\x06\x01\x00"  # minimal but wrong DER
    b64_body = base64.b64encode(garbage_der).decode("ascii")
    corrupted = lines[0] + "\n" + b64_body + "\n" + lines[-1] + "\n"
    return corrupted.encode("utf-8")


# ---------------------------------------------------------------------------
# Property 1 (of P3): Unconstrained bytes never pass validation
# ---------------------------------------------------------------------------
#
# **Validates: Requirements R8.5, R8.6, R8.7**


@given(b=st.binary())
@settings(max_examples=300)
def test_random_bytes_always_rejected(b: bytes) -> None:
    """Arbitrary bytes must raise ``InvalidPemError`` or ``InvalidKeyTypeError``.

    **Validates: Requirements R8.5, R8.6, R8.7**

    This is the broadest negative property: for *any* byte sequence drawn
    from the unconstrained ``binary()`` strategy, ``validate_pem`` must
    never return successfully. The function must always raise one of the
    two expected exception types — no silent acceptance, no unexpected
    exception type.
    """
    try:
        validate_pem(b)
        # If we reach here, validate_pem returned without raising — that
        # means random bytes passed validation, which violates P3.
        raise AssertionError(
            f"validate_pem accepted random bytes without raising: {b!r:.200}"
        )
    except (InvalidPemError, InvalidKeyTypeError):
        pass  # Expected — the function correctly rejected the input.


# ---------------------------------------------------------------------------
# Property 2 (of P3): Valid SECP384R1 PEMs round-trip successfully
# ---------------------------------------------------------------------------
#
# **Validates: Requirements R8.1**


@given(data=st.data())
@settings(max_examples=30)
def test_secp384r1_pem_round_trips(data: st.DataObject) -> None:
    """On-the-fly SECP384R1 PEMs must be accepted and returned unchanged.

    **Validates: Requirements R8.1**

    We generate a fresh SECP384R1 key pair for each example (via
    ``cryptography.hazmat``, a dev-only dependency) and assert that
    ``validate_pem`` returns the PEM string byte-identical to the input.
    The ``data`` strategy is used to drive Hypothesis's example machinery
    while the actual key generation is done imperatively — EC key
    generation is expensive and not meaningfully parameterizable.
    """
    # Draw a throwaway value to keep Hypothesis's shrinking machinery
    # engaged; the actual key is generated fresh each time.
    _ = data.draw(st.integers(min_value=0, max_value=2**32 - 1), label="seed")

    pem_bytes = _generate_ec_pem(ec.SECP384R1())
    result = validate_pem(pem_bytes)

    # Must return a string.
    assert isinstance(result, str)
    # Must be byte-identical to the input decoded as UTF-8.
    assert result == pem_bytes.decode("utf-8")
    # Must contain the PEM envelope markers.
    assert result.startswith("-----BEGIN PUBLIC KEY-----\n")
    assert "-----END PUBLIC KEY-----" in result


# ---------------------------------------------------------------------------
# Property 3 (of P3): Wrong EC curves are rejected
# ---------------------------------------------------------------------------
#
# **Validates: Requirements R8.6**


@given(
    curve=st.sampled_from([ec.SECP256R1(), ec.SECP521R1()])
)
@settings(max_examples=20)
def test_wrong_ec_curves_rejected(curve: ec.EllipticCurve) -> None:
    """PEM-encoded EC keys on non-SECP384R1 curves must raise ``InvalidKeyTypeError``.

    **Validates: Requirements R8.6**

    The PEM envelope and DER structure are valid — the only thing wrong is
    the curve OID. ``validate_pem`` must detect this and raise
    ``InvalidKeyTypeError`` specifically (not ``InvalidPemError``), because
    the PEM *parsed* correctly but the key type is wrong.
    """
    pem_bytes = _generate_ec_pem(curve)

    try:
        validate_pem(pem_bytes)
        raise AssertionError(
            f"validate_pem accepted a {curve.name} PEM without raising"
        )
    except InvalidKeyTypeError:
        pass  # Expected — correct rejection for wrong curve.


# ---------------------------------------------------------------------------
# Property 4 (of P3): RSA keys are rejected
# ---------------------------------------------------------------------------
#
# **Validates: Requirements R8.6**


@given(data=st.data())
@settings(max_examples=5)
def test_rsa_keys_rejected(data: st.DataObject) -> None:
    """PEM-encoded RSA public keys must be rejected.

    **Validates: Requirements R8.6**

    RSA's ``AlgorithmIdentifier`` uses a ``NULL`` parameter instead of a
    curve OID, so the DER walker may fail at different points depending on
    implementation. We accept either ``InvalidKeyTypeError`` (wrong OIDs)
    or ``InvalidPemError`` (DER walker can't find two OIDs) — both are
    correct rejections.
    """
    _ = data.draw(st.integers(min_value=0, max_value=2**32 - 1), label="seed")

    pem_bytes = _generate_rsa_pem()

    try:
        validate_pem(pem_bytes)
        raise AssertionError("validate_pem accepted an RSA PEM without raising")
    except (InvalidPemError, InvalidKeyTypeError):
        pass  # Expected — correct rejection for wrong algorithm.


# ---------------------------------------------------------------------------
# Property 5 (of P3): Corrupted base64 payloads are rejected
# ---------------------------------------------------------------------------
#
# **Validates: Requirements R8.5, R8.7**


@given(data=st.data())
@settings(max_examples=20)
def test_corrupted_base64_payloads_rejected(data: st.DataObject) -> None:
    """Valid PEM envelopes with corrupted base64 bodies must raise.

    **Validates: Requirements R8.5, R8.7**

    We start with a genuine SECP384R1 PEM (so the envelope is correct),
    then replace the base64 body with garbage that decodes to invalid DER.
    ``validate_pem`` must raise ``InvalidPemError`` (or, in edge cases
    where the garbage happens to parse as DER with wrong OIDs,
    ``InvalidKeyTypeError``).
    """
    _ = data.draw(st.integers(min_value=0, max_value=2**32 - 1), label="seed")

    pem_bytes = _generate_ec_pem(ec.SECP384R1())
    corrupted = _corrupt_pem_base64(pem_bytes)

    try:
        validate_pem(corrupted)
        raise AssertionError(
            "validate_pem accepted a PEM with corrupted base64 body"
        )
    except (InvalidPemError, InvalidKeyTypeError):
        pass  # Expected — correct rejection for corrupted payload.
